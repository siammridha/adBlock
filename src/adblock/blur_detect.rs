//! Server-side picture blur: the same person detector as the browser runtime
//! (`injected/blur_runtime.js`), run here instead — on the way through, not
//! in the visitor's browser. Supports both blur modes (whole picture or just
//! each person's box) and grayscale, the same as the browser runtime.
//! Prototype: images only, no video.

use image::{DynamicImage, GenericImageView};
use ort::environment::Environment;
use ort::ep::coreml::ComputeUnits;
use ort::ep::{CoreML, ExecutionProviderDispatch, OpenVINO};
use ort::session::{RunOptions, Session};
use ort::value::Tensor;
use std::sync::{Arc, Mutex};

use super::hangup::Hangup;

const MODEL_SIZE: u32 = 640;
const CLASSES: [&str; 4] = ["woman", "man", "girl", "person"];
const IOU: f32 = 0.7;
const MAX_DETECTED: usize = 70;

pub(crate) struct Detection {
    pub(crate) class: &'static str,
    #[allow(dead_code)] // kept for parity with the browser runtime's report; not read yet
    pub(crate) score: f32,
    /// (top, left, bottom, right) in the original picture's own pixels.
    pub(crate) bbox: (f32, f32, f32, f32),
}

pub(crate) struct BlurModel {
    // &'static, from Box::leak: ort's `load-dynamic` has an open upstream bug
    // (pykeio/ort#609) where its exit-time cleanup reads memory in the
    // dlopen'd onnxruntime library after that library has already started
    // unloading, crashing on process exit — reproduces even with plain CPU,
    // nothing CUDA-specific about it. The confirmed workaround is keeping a
    // Session reference alive forever so the environment's refcount never
    // hits zero and that teardown path never runs. BlurModel is already a
    // process-lifetime singleton (behind AdBlocker's OnceLock), so never
    // freeing it isn't a real leak — it just makes that the whole truth.
    session: &'static Mutex<Session>,
    /// Which execution provider actually took the model, decided once at
    /// load by asking each GPU provider to error out rather than silently
    /// fall back, so this reports the truth instead of just what was asked
    /// for. Read by the caller to tag its own per-request log line.
    provider: &'static str,
}

/// Path to the onnxruntime shared library `ort`'s `load-dynamic` feature
/// loads at first use: `$ORT_DYLIB_PATH` if set, else where Alpine's
/// `onnxruntime` package installs it. macOS and Windows have no such package,
/// so there it is `onnxruntime<ext>` next to the model; a CoreML-capable build
/// turns on Apple GPU acceleration.
pub(crate) fn dylib_path(model_path: &std::path::Path) -> std::path::PathBuf {
    if let Ok(p) = std::env::var("ORT_DYLIB_PATH") {
        if !p.is_empty() {
            return std::path::PathBuf::from(p);
        }
    }
    if cfg!(target_os = "windows") {
        model_path.with_file_name("onnxruntime.dll")
    } else if cfg!(target_os = "macos") {
        model_path.with_file_name("onnxruntime.dylib")
    } else {
        "/usr/lib/libonnxruntime.so.1".into()
    }
}

/// One attempt at building a session with a specific provider list. `None`
/// means this provider didn't take (missing on this host, or the loaded
/// onnxruntime build wasn't compiled with it) — the caller tries the next.
fn try_session(env: &Environment, path: &std::path::Path, eps: Vec<ExecutionProviderDispatch>) -> Option<Session> {
    Session::builder(env).ok()?.with_execution_providers(eps).ok()?.commit_from_file(path).ok()
}

impl BlurModel {
    pub(crate) fn load(path: &std::path::Path) -> Result<Self, String> {
        let dylib = dylib_path(path);
        let env = ort::init_from(&dylib)
            .map_err(|e| format!("onnxruntime dylib at {}: {e}", dylib.display()))?
            .build()
            .map_err(|e| e.to_string())?;

        // Ask each GPU provider alone, with error_on_failure so a provider
        // that can't actually register comes back as an Err here instead of
        // ort silently falling through to CPU inside a shared list — that's
        // the only way to know afterwards which one is really running.
        let (session, provider) = if let Some(session) =
            try_session(&env, path, vec![OpenVINO::default().with_device_type("GPU").build().error_on_failure()])
        {
            (session, "openvino")
        } else if let Some(session) = try_session(
            &env,
            path,
            vec![CoreML::default().with_compute_units(ComputeUnits::CPUAndGPU).build().error_on_failure()],
        ) {
            (session, "coreml")
        } else {
            let session = Session::builder(&env)
                .map_err(|e| e.to_string())?
                .commit_from_file(path)
                .map_err(|e| e.to_string())?;
            (session, "cpu")
        };
        Ok(Self { session: Box::leak(Box::new(Mutex::new(session))), provider })
    }

    /// Which execution provider is actually running this model: `"openvino"`,
    /// `"coreml"`, or `"cpu"`.
    pub(crate) fn provider(&self) -> &'static str {
        self.provider
    }

    /// Everybody the detector found in this picture, above `score_threshold`.
    /// A hang-up before the model gets its turn skips the run, and one during
    /// it ends the run early; either way the answer is an error.
    pub(crate) fn detect(
        &self,
        image_bytes: &[u8],
        score_threshold: f32,
        hangup: &Hangup,
    ) -> Result<Vec<Detection>, String> {
        let img = image::load_from_memory(image_bytes).map_err(|e| e.to_string())?;
        let (w, h) = img.dimensions();
        let (input, scale) = letterbox(&img);
        let tensor = Tensor::from_array(([1usize, MODEL_SIZE as usize, MODEL_SIZE as usize, 3usize], input))
            .map_err(|e| e.to_string())?;
        let mut session = self.session.lock().map_err(|_| "model session mutex poisoned".to_string())?;
        if hangup.gone() {
            return Err("client gone".to_string());
        }
        let run = Arc::new(RunOptions::new().map_err(|e| e.to_string())?);
        hangup.attach(&run);
        let ran = session.run_with_options(ort::inputs![tensor], &*run);
        hangup.detach();
        let outputs = ran.map_err(|e| e.to_string())?;
        let (_, data) = outputs[0].try_extract_tensor::<f32>().map_err(|e| e.to_string())?;
        let mut found = decode(data, score_threshold);
        // Boxes come back in the model's 640x640 letterbox space; undo that scale
        // to land back in the picture's own pixels, where the caller blurs.
        for d in &mut found {
            let (top, left, bottom, right) = d.bbox;
            d.bbox = (
                (top / scale).clamp(0.0, h as f32),
                (left / scale).clamp(0.0, w as f32),
                (bottom / scale).clamp(0.0, h as f32),
                (right / scale).clamp(0.0, w as f32),
            );
        }
        Ok(found)
    }
}

/// Pad the picture to a square at the top-left and scale it into the model's
/// 640x640 input — the same padding blur_runtime.js does in its worker, so
/// the two give the same verdict on the same picture. NHWC, 0..1, matching
/// `tf.browser.fromPixels(pixels).toFloat().div(255)` there. Returns the scale
/// applied, so a box the model reports can be converted back to the original
/// picture's own pixels.
fn letterbox(img: &DynamicImage) -> (Vec<f32>, f32) {
    let (w, h) = img.dimensions();
    let side = w.max(h) as f32;
    let scale = MODEL_SIZE as f32 / side;
    let rw = ((w as f32) * scale).round().max(1.0) as u32;
    let rh = ((h as f32) * scale).round().max(1.0) as u32;
    let resized = img.resize_exact(rw, rh, image::imageops::FilterType::Triangle).to_rgb8();

    let mut data = vec![0f32; (MODEL_SIZE * MODEL_SIZE * 3) as usize];
    for (x, y, px) in resized.enumerate_pixels() {
        let i = ((y * MODEL_SIZE + x) * 3) as usize;
        data[i] = px[0] as f32 / 255.0;
        data[i + 1] = px[1] as f32 / 255.0;
        data[i + 2] = px[2] as f32 / 255.0;
    }
    (data, scale)
}

/// The model's head is raw, same as the browser worker's: every candidate,
/// nothing suppressed. `[1, 4 + classes, N]` comes out, so row `c` of the flat
/// buffer holds candidate `i`'s c-th number at `c*N + i`.
fn decode(data: &[f32], score_threshold: f32) -> Vec<Detection> {
    let n = data.len() / (4 + CLASSES.len());
    let at = |c: usize, i: usize| data[c * n + i];

    // Boxes as (top, left, bottom, right) in the model's 640-space, which is
    // what non-max suppression compares; the caller only ever sees the class
    // and score, so nothing here converts them back to the original picture.
    let mut boxes: Vec<(f32, f32, f32, f32)> = Vec::new();
    let mut scores: Vec<f32> = Vec::new();
    let mut classes: Vec<usize> = Vec::new();
    for i in 0..n {
        let (cx, cy, bw, bh) = (at(0, i), at(1, i), at(2, i), at(3, i));
        let (mut best_c, mut best_s) = (0usize, f32::MIN);
        for (c, _) in CLASSES.iter().enumerate() {
            let s = at(4 + c, i);
            if s > best_s {
                best_s = s;
                best_c = c;
            }
        }
        if best_s < score_threshold {
            continue;
        }
        boxes.push((cy - bh / 2.0, cx - bw / 2.0, cy + bh / 2.0, cx + bw / 2.0));
        scores.push(best_s);
        classes.push(best_c);
    }

    nms(&boxes, &scores)
        .into_iter()
        .take(MAX_DETECTED)
        .map(|i| Detection { class: CLASSES[classes[i]], score: scores[i], bbox: boxes[i] })
        .collect()
}

/// Greedy non-max suppression: highest score first, drop anything left that
/// overlaps a kept box past `IOU`. Same rule as the browser worker's
/// `tf.image.nonMaxSuppressionAsync`.
fn nms(boxes: &[(f32, f32, f32, f32)], scores: &[f32]) -> Vec<usize> {
    let mut order: Vec<usize> = (0..boxes.len()).collect();
    order.sort_by(|&a, &b| scores[b].partial_cmp(&scores[a]).unwrap());
    let mut keep: Vec<usize> = Vec::new();
    for i in order {
        if !keep.iter().any(|&k| iou(boxes[i], boxes[k]) > IOU) {
            keep.push(i);
        }
    }
    keep
}

fn iou(a: (f32, f32, f32, f32), b: (f32, f32, f32, f32)) -> f32 {
    let (ay0, ax0, ay1, ax1) = a;
    let (by0, bx0, by1, bx1) = b;
    let inter = (ay1.min(by1) - ay0.max(by0)).max(0.0) * (ax1.min(bx1) - ax0.max(bx0)).max(0.0);
    let area_a = (ay1 - ay0).max(0.0) * (ax1 - ax0).max(0.0);
    let area_b = (by1 - by0).max(0.0) * (bx1 - bx0).max(0.0);
    let union = area_a + area_b - inter;
    if union <= 0.0 { 0.0 } else { inter / union }
}

/// Same formula as blur_runtime.js: strictness runs 10-100 and moves how sure
/// the detector has to be that it found a person, 0.35 at the default 40.
pub(crate) fn score_threshold(strictness: u8) -> f32 {
    (0.35 * (100 - strictness as i32) as f32 / 60.0).max(0.05)
}

/// Downscale then back up — the same "soften" trick blur_runtime.js uses
/// (a canvas filter is a no-op in Safari, but every browser can shrink and
/// regrow a picture). `gray` drains the colour out the same way the browser
/// runtime's saturation blend does, just by luminance instead.
fn soften(img: &DynamicImage, radius: u32, gray: bool) -> image::RgbImage {
    let (w, h) = img.dimensions();
    let f = radius.max(1);
    let sw = (w / f).max(1);
    let sh = (h / f).max(1);
    let small = img.resize_exact(sw, sh, image::imageops::FilterType::Triangle);
    let mut soft = small.resize_exact(w, h, image::imageops::FilterType::Triangle).to_rgb8();
    if gray {
        for px in soft.pixels_mut() {
            let l = (0.299 * px[0] as f32 + 0.587 * px[1] as f32 + 0.114 * px[2] as f32) as u8;
            *px = image::Rgb([l, l, l]);
        }
    }
    soft
}

fn encode_jpeg(img: &image::RgbImage) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    img.write_to(&mut std::io::Cursor::new(&mut out), image::ImageFormat::Jpeg)
        .map_err(|e| e.to_string())?;
    Ok(out)
}

/// Blur mode "whole blur": the entire picture, softened.
pub(crate) fn blur_whole(
    image_bytes: &[u8],
    radius: u32,
    gray: bool,
    hangup: &Hangup,
) -> Result<Vec<u8>, String> {
    let img = image::load_from_memory(image_bytes).map_err(|e| e.to_string())?;
    let soft = soften(&img, radius, gray);
    check_line(hangup)?;
    encode_jpeg(&soft)
}

fn check_line(hangup: &Hangup) -> Result<(), String> {
    match hangup.gone() {
        true => Err("client gone".to_string()),
        false => Ok(()),
    }
}

/// Blur mode "specific blur": soften the whole picture into a scratch copy,
/// same as `blur_whole`, then copy each wanted person's box back from that
/// copy onto the sharp original — pre-blurred pixels rather than blurring
/// each box in place, so there is no dark halo where a blur at a box's edge
/// would otherwise sample past it into nothing. Same approach as
/// blur_runtime.js's `dataUrl`.
pub(crate) fn blur_regions(
    image_bytes: &[u8],
    radius: u32,
    gray: bool,
    boxes: &[(f32, f32, f32, f32)],
    hangup: &Hangup,
) -> Result<Vec<u8>, String> {
    let img = image::load_from_memory(image_bytes).map_err(|e| e.to_string())?;
    let (w, h) = img.dimensions();
    let soft = soften(&img, radius, gray);
    check_line(hangup)?;
    let mut out = img.to_rgb8();
    for &(top, left, bottom, right) in boxes {
        let x0 = left.max(0.0).round() as u32;
        let y0 = top.max(0.0).round() as u32;
        let x1 = (right.max(0.0).round() as u32).min(w);
        let y1 = (bottom.max(0.0).round() as u32).min(h);
        for y in y0..y1 {
            for x in x0..x1 {
                out.put_pixel(x, y, *soft.get_pixel(x, y));
            }
        }
    }
    check_line(hangup)?;
    encode_jpeg(&out)
}

/// Whether a detection is one the settings want blurred. Girl goes with
/// woman — same as blur_runtime.js's `wanted()` — because the model splits
/// them by how old the body looks, not by the switch this is asking about.
/// Person is somebody the model could not read either way and is left alone.
fn wanted(d: &Detection, blur_men: bool, blur_women: bool) -> bool {
    (d.class == "man" && blur_men) || ((d.class == "woman" || d.class == "girl") && blur_women)
}

/// The boxes of just the detections the settings want blurred — what "specific
/// blur" mode covers, leaving anyone not picked (and any plain "person" the
/// model could not read either way) untouched.
pub(crate) fn wanted_boxes(
    detections: &[Detection],
    blur_men: bool,
    blur_women: bool,
) -> Vec<(f32, f32, f32, f32)> {
    detections.iter().filter(|d| wanted(d, blur_men, blur_women)).map(|d| d.bbox).collect()
}

/// Head counts for the caller's log, grouped the same way `wanted_boxes` reads
/// classes: girl counts as woman, person is somebody the model could not read
/// either way.
pub(crate) fn count_tags(detections: &[Detection]) -> Vec<String> {
    let men = detections.iter().filter(|d| d.class == "man").count();
    let women = detections.iter().filter(|d| d.class == "woman" || d.class == "girl").count();
    let person = detections.iter().filter(|d| d.class == "person").count();
    vec![format!("men:{men}"), format!("women:{women}"), format!("person:{person}")]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn model_dir() -> std::path::PathBuf {
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("data/blur-model")
    }

    /// The one runnable check for this file's logic. The ONNX model and its
    /// test fixtures are local dev data (gitignored, see
    /// `AdblockConfig::blur_model_dir`) and onnxruntime is a system package,
    /// so this skips rather than fails when they are not present.
    #[test]
    fn detects_people_and_clears_an_empty_picture() {
        let dir = model_dir();
        let model_path = dir.join("model.onnx");
        if !model_path.exists() || !dylib_path(&model_path).exists() {
            eprintln!(
                "skipping: needs {} and {}",
                model_path.display(),
                dylib_path(&model_path).display()
            );
            return;
        }
        let model = BlurModel::load(&model_path).expect("model loads");
        eprintln!("blur model provider: {}", model.provider());

        let person = std::fs::read(dir.join("test-person.jpg")).expect("test-person.jpg fixture");
        let found = model.detect(&person, 0.05, &Hangup::default()).expect("detects on a real photo");
        assert!(
            !wanted_boxes(&found, true, true).is_empty(),
            "expected at least one person, got {:?}",
            found.iter().map(|d| d.class).collect::<Vec<_>>()
        );

        let empty = std::fs::read(dir.join("test-empty.jpg")).expect("test-empty.jpg fixture");
        let found = model.detect(&empty, 0.05, &Hangup::default()).expect("detects on a blank picture");
        assert!(
            wanted_boxes(&found, true, true).is_empty(),
            "expected nobody in a blank picture, got {:?}",
            found.iter().map(|d| d.class).collect::<Vec<_>>()
        );
    }
}
