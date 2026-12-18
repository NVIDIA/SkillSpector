function _asyncIterator(r) {
  var t,
    n,
    o,
    e = 2;
  for ("undefined" != typeof Symbol && (n = Symbol.asyncIterator, o = Symbol.iterator); e--;) {
    if (n && null != (t = r[n])) return t.call(r);
    if (o && null != (t = r[o])) return new AsyncFromSyncIterator(t.call(r));
    n = "@@asyncIterator", o = "@@iterator";
  }
  throw new TypeError("Object is not async iterable");
}
function AsyncFromSyncIterator(r) {
  function AsyncFromSyncIteratorContinuation(r, t) {
    if (Object(r) !== r) return Promise.reject(new TypeError(r + " is not an object."));
    var n,
      o = r.done,
      e = r.value;
    try {
      n = Promise.resolve(e);
    } catch (r) {
      if (t && !o) try {
        closeSyncIterator(t);
      } catch (r) {}
      return Promise.reject(r);
    }
    return n.then(function (r) {
      return {
        value: r,
        done: o
      };
    }, t && !o ? function (r) {
      try {
        closeSyncIterator(t);
      } catch (r) {}
      throw r;
    } : void 0);
  }
  function closeSyncIterator(r) {
    var t = r["return"];
    null != t && t.call(r);
  }
  return AsyncFromSyncIterator = function AsyncFromSyncIterator(r) {
    this.s = r, this.n = r.next;
  }, AsyncFromSyncIterator.prototype = {
    s: null,
    n: null,
    next: function next() {
      return AsyncFromSyncIteratorContinuation(this.n.apply(this.s, arguments), this.s);
    },
    "return": function _return(r) {
      var t = this.s["return"];
      return void 0 === t ? Promise.resolve({
        value: r,
        done: !0
      }) : AsyncFromSyncIteratorContinuation(t.apply(this.s, arguments));
    },
    "throw": function _throw() {
      var r = this.s,
        t = r["throw"];
      return void 0 === t ? new Promise(function (t, n) {
        closeSyncIterator(r), n(new TypeError("The iterator does not provide a 'throw' method"));
      }) : AsyncFromSyncIteratorContinuation(t.apply(r, arguments), r);
    }
  }, new AsyncFromSyncIterator(r);
}
module.exports = _asyncIterator, module.exports.__esModule = true, module.exports["default"] = module.exports;