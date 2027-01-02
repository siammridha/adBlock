//! The blur done here instead of in the browser, and the model files both read.

use std::sync::Arc;

use super::{blur_detect, encoding, picture, rewrite, AdBlocker, Hangup, ResponseEdit};

impl AdBlocker {
    /// The server-side blur prototype: look at a picture's own bytes and, if
    /// somebody the settings want blurred is in it, hand back a blurred copy —
    /// the whole picture or just the boxes found, per `blur_regions`, grayscale
    /// per `blur_gray`, same as the browser runtime. `None` before detection
    /// ever runs — settings off, no model — because there is nothing
    /// for the caller's log to say yet. Once detection runs, always `Some`,
    /// tagged with what it found, so a picture nobody was in can be told apart
    /// from one detection failed on.
    pub(super) fn edit_image(
        &self,
        parts: &mut hyper::http::response::Parts,
        body: &[u8],
        hangup: &Hangup,
    ) -> Option<ResponseEdit> {
        let on = self.decisions.settings();
        if !on.blurring_server() {
            return None;
        }
        if hangup.gone() {
            return None;
        }
        let model = self.blur_model()?;
        let _turn = picture::wait_turn();
        if hangup.gone() {
            return None;
        }
        let threshold = blur_detect::score_threshold(on.blur_strictness);
        let seen = encoding::unpacked(&parts.headers, body, rewrite::MAX_IMAGE_BYTES)
            .and_then(|body| picture::open(&body))
            .and_then(|img| Ok((model.detect(&img, threshold, hangup)?, img)));
        // The caller left, so nothing below would be read.
        if hangup.gone() {
            return None;
        }
        if let Some(stats) = self.stats.get() {
            stats.count(crate::stats::api::Metric::ImagesProcessed, "");
        }
        let (found, img) = match seen {
            Ok(seen) => seen,
            Err(e) => {
                tracing::warn!(error = %e, "server blur: detection failed, forwarding original");
                return Some(tagged(None, "failed", &[]));
            }
        };
        let mut counts = blur_detect::count_tags(&found);
        counts.push(format!("gpu:{}", model.provider()));
        let boxes = blur_detect::wanted_boxes(&found, on.blur_men, on.blur_women);
        if boxes.is_empty() {
            return Some(tagged(None, "clear", &counts));
        }
        let result = if on.blur_regions {
            blur_detect::blur_regions(&img, on.blur_amount as u32, on.blur_gray, &boxes, hangup)
        } else {
            blur_detect::blur_whole(&img, on.blur_amount as u32, on.blur_gray, hangup)
        };
        let blurred = match result {
            Ok(b) => b,
            Err(_) if hangup.gone() => return None,
            Err(e) => {
                tracing::warn!(error = %e, "server blur: blurring failed, forwarding original");
                return Some(tagged(None, "failed", &counts));
            }
        };
        parts.headers.remove(hyper::header::CONTENT_LENGTH);
        parts.headers.remove(hyper::header::CONTENT_ENCODING);
        parts.headers.insert(
            hyper::header::CONTENT_TYPE,
            hyper::header::HeaderValue::from_static("image/jpeg"),
        );
        Some(tagged(Some(blurred), "processed", &counts))
    }

    /// The prototype's model, loaded the first time it is needed. `None` if
    /// there is no model to load — a fresh checkout has none until one is put
    /// in `<data>/blur-model/model.onnx` by hand, same as the browser
    /// runtime's own weights.
    pub(super) fn blur_model(&self) -> Option<&blur_detect::BlurModel> {
        self.blur_model
            .get_or_init(|| {
                let path = self.blur_model_dir.join("model.onnx");
                blur_detect::BlurModel::load(&path)
                    .map_err(|e| tracing::warn!(error = %e, path = %path.display(), "server blur: model did not load"))
                    .ok()
            })
            .as_ref()
    }

    /// One file of the picture detector's model, for a filtered page to fetch.
    /// `None` if the name is not one of the model's files or the file is not
    /// there — a fresh checkout has no model until one is put in
    /// `<data>/blur-model/`, and the runtime reports that as a detector that
    /// would not load.
    ///
    /// The name comes off the URL of a request from a page, so it is checked
    /// here: only the manifest and the weight shards beside it are reachable,
    /// and a name carrying a path of its own reads nothing.
    pub(super) fn blur_model_file(&self, name: &str) -> Option<(Vec<u8>, &'static str)> {
        let mime = match name {
            "model.json" => "application/json",
            n if n.ends_with(".bin") => "application/octet-stream",
            _ => return None,
        };
        if name.contains(['/', '\\']) || name.starts_with('.') {
            return None;
        }
        let known = self.blur_model_files.lock().expect("model files lock").get(name).cloned();
        let file = match known {
            Some(file) => file,
            None => {
                let file: Arc<[u8]> = std::fs::read(self.blur_model_dir.join(name)).ok()?.into();
                let mut files = self.blur_model_files.lock().expect("model files lock");
                files.insert(name.to_string(), file.clone());
                file
            }
        };
        Some((file.to_vec(), mime))
    }
}

/// A server-blur outcome tag plus the head counts that go with it, for
/// `edit_image`'s three return paths.
pub(super) fn tagged(body: Option<Vec<u8>>, outcome: &str, counts: &[String]) -> ResponseEdit {
    let mut injected = vec![outcome.to_string()];
    injected.extend_from_slice(counts);
    ResponseEdit { body, scriptlets: Vec::new(), injected }
}
