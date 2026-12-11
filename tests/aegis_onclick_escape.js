const src = require('fs').readFileSync(process.argv[2], 'utf8');
const m = src.match(/function _aegJs[\s\S]*?\n}\n\nfunction _aegE[\s\S]*?\n}\n/)[0];
eval(m.replace(/function (\w+)/g, 'global.$1 = function'));
const evil = "x');alert(1);('";
const attr = `_aegLookup(${_aegJs(evil)})`;
// emulate HTML attribute decoding
const decoded = attr.replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
let got; global._aegLookup = v => { got = v; };
eval(decoded);
console.log(got === evil ? 'SAFE' : 'BROKEN', decoded);
