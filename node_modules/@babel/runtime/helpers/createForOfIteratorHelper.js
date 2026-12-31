var unsupportedIterableToArray = require("./unsupportedIterableToArray.js");
function _createForOfIteratorHelper(r, t) {
  var e = "undefined" != typeof Symbol && r[Symbol.iterator] || r["@@iterator"];
  if (!e) {
    if (Array.isArray(r) || (e = unsupportedIterableToArray(r)) || t && r && "number" == typeof r.length) {
      e && (r = e);
      var _n = 0,
        F = function F() {};
      return {
        s: F,
        n: function n() {
          return _n >= r.length ? {
            done: !0
          } : {
            done: !1,
            value: r[_n++]
          };
        },
        e: function e(r) {
          throw r;
        },
        f: F
      };
    }
    throw new TypeError("Invalid attempt to iterate non-iterable instance.\nIn order to be iterable, non-array objects must have a [Symbol.iterator]() method.");
  }
  var o,
    a = !0,
    i = !1;
  return {
    s: function s() {
      e = e.call(r);
    },
    n: function n() {
      var r = e.next();
      return a = r.done, r;
    },
    e: function e(r) {
      i = !0, o = r;
    },
    f: function f() {
      try {
        if (!a) {
          var r = e["return"];
          if (null != r && (r = r.call(e), Object(r) !== r)) throw TypeError("iterator result is not an object");
        }
      } finally {
        if (i) throw o;
      }
    }
  };
}
module.exports = _createForOfIteratorHelper, module.exports.__esModule = true, module.exports["default"] = module.exports;