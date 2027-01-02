// The picture detector, run in a worker so it never holds the page up: hand it a
// frame and the lowest score that counts, get back one entry per person found.
//
// It is a file on the page's own address, not a blob the page builds, so that a
// site's Content-Security-Policy can name it. Its weights come from that address
// too. __ROUTE_PREFIX__ is replaced with the path Adblock reserves.
//
// ponytail: the library is fetched from someone else's host at page load.
// Adblock already serves the weights; put the library beside them if that ever
// matters.
importScripts("https://cdn.jsdelivr.net/npm/@tensorflow/tfjs@4.22.0/dist/tf.min.js");

// The model as HaramBlur exports and configures it: a 640x640 input, four box
// numbers and four class scores per candidate, and its own bars for how much
// two boxes may overlap and how many people it will report at once.
var SIZE = 640;
var CLASSES = ["woman", "man", "girl", "person"];
var MAX_DETECTED = 70;
var IOU = 0.7;

// The frame is padded out to a square at the top left and scaled into the
// model's input, which is what HaramBlur does. A picture stretched into a
// square instead would reach the detector with people no longer shaped like
// people. How much padding was added is kept, so the boxes can be put back
// onto the frame afterwards.
//
// The model's head is raw: it emits every candidate it has, with nothing
// suppressed and no box assembled, so that is done here. Step for step this is
// HaramBlur's own decode: centre and size to corners, best class per
// candidate, then non-max suppression on the score.
var canvas = new OffscreenCanvas(SIZE, SIZE);
var ctx = canvas.getContext('2d', { willReadFrequently: true });
var model = null;
var ready = tf.ready()
  .then(function () {
    return tf.loadGraphModel(location.origin + "__ROUTE_PREFIX__blur-model/model.json");
  })
  .then(function (m) {
    model = m;
    postMessage({ ready: true, backend: tf.getBackend() });
  }, function (e) {
    postMessage({ ready: false, why: String((e && e.message) || e) });
    throw e;
  });
onmessage = function (e) {
  var id = e.data.id, score = e.data.score;
  var bmp = e.data.bmp, w = bmp.width, h = bmp.height;
  ready.then(function () {
    // A square as wide as the longer side, the frame in its top-left corner and
    // the rest left black.
    var side = Math.max(w, h), scale = SIZE / side;
    ctx.clearRect(0, 0, SIZE, SIZE);
    ctx.drawImage(bmp, 0, 0, w * scale, h * scale);
    bmp.close();
    var pixels = ctx.getImageData(0, 0, SIZE, SIZE);
    // [1, 4 + classes, N] comes out, a candidate per column. Transposed so that
    // a candidate is a row, which is what every slice below reads.
    var rows = tf.tidy(function () {
      var input = tf.browser.fromPixels(pixels).toFloat().div(255).expandDims(0);
      return model.execute(input).transpose([0, 2, 1]);
    });
    var boxes = tf.tidy(function () {
      var bw = rows.slice([0, 0, 2], [-1, -1, 1]);
      var bh = rows.slice([0, 0, 3], [-1, -1, 1]);
      var x = tf.sub(rows.slice([0, 0, 0], [-1, -1, 1]), tf.div(bw, 2));
      var y = tf.sub(rows.slice([0, 0, 1], [-1, -1, 1]), tf.div(bh, 2));
      // Suppression takes each box top edge first, not left edge first.
      return tf.concat([y, x, tf.add(y, bh), tf.add(x, bw)], 2).squeeze();
    });
    var best = tf.tidy(function () {
      var c = rows.slice([0, 0, 4], [-1, -1, CLASSES.length]).squeeze(0);
      return [c.max(1), c.argMax(1)];
    });
    rows.dispose();
    // Nothing here is inside a tidy, because suppression is asynchronous. Every
    // tensor made along the way is listed as it is made and the whole list is
    // dropped at the end, whether the frame worked or not — a leak here is a
    // leak per frame, and a video brings five a second.
    var junk = [boxes, best[0], best[1]];
    return tf.image
      .nonMaxSuppressionAsync(boxes, best[0], MAX_DETECTED, IOU, score)
      .then(function (keep) {
        var got = [boxes.gather(keep, 0), best[0].gather(keep, 0), best[1].gather(keep, 0)];
        junk.push(keep, got[0], got[1], got[2]);
        return Promise.all([got[0].array(), got[1].array(), got[2].array()]);
      })
      .then(function (got) {
        // Back off the padded square and onto the frame, as fractions of it, which
        // is how the page places a patch.
        var xr = side / (SIZE * w), yr = side / (SIZE * h);
        return got[0].map(function (b, i) {
          return {
            gender: CLASSES[got[2][i]],
            score: got[1][i],
            // No age: this model does not read one, and null is how the page is told to
            // leave that gate alone rather than treat everyone as a newborn.
            age: null,
            face: got[1][i],
            box: [b[1] * xr, b[0] * yr, b[3] * xr, b[2] * yr],
          };
        });
      })
      .finally(function () { tf.dispose(junk); });
  }).then(function (out) {
    postMessage({ id: id, out: out });
  }).catch(function (err) {
    // A frame the page is not allowed to read poisons the canvas it was drawn
    // on, and every frame after it fails the same way on the same canvas — one
    // cross-origin video would take every picture on the page down with it. So
    // the canvas is thrown away on any failure rather than reused.
    canvas = new OffscreenCanvas(SIZE, SIZE);
    ctx = canvas.getContext('2d', { willReadFrequently: true });
    postMessage({ id: id, out: null, why: String((err && err.message) || err) });
  });
};
