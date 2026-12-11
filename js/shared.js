"use strict";

/* ============================================================
 * 工具箱共享基础库（挂在 window.Toolbox，供各栏目 HTML 复用）
 * ============================================================ */
const QR_MAX_LENGTH = 1024;
const RANDOM_NUM_MAX_COUNT = 1000;

const $ = (sel, root) => (root || document).querySelector(sel);
const $$ = (sel, root) => Array.from((root || document).querySelectorAll(sel));

function escapeHtml(s) {
    return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function indexToLineCol(text, index) {
    let line = 1, col = 1;
    const n = Math.min(index, text.length);
    for (let i = 0; i < n; i++) {
        if (text[i] === '\n') { line++; col = 1; } else col++;
    }
    return { line, col };
}

class FormatError extends Error {
    constructor(message, index, text) {
        super(message);
        this.name = 'FormatError';
        this.index = Math.max(0, Math.min(index == null ? 0 : index, (text || '').length));
        const p = indexToLineCol(text || '', this.index);
        this.line = p.line;
        this.column = p.col;
    }
}

function setStatusEl(el, msg, kind) {
    el.textContent = msg;
    el.className = 'status ' + (kind || 'info');
}

function renderErrorPanel(box, error, text) {
    if (!error) { box.hidden = true; return; }
    box.hidden = false;
    const lines = text.split('\n');
    const lineNo = error.line || 1;
    const colNo = error.column || 1;
    const from = Math.max(1, lineNo - 2);
    const to = Math.min(lines.length, lineNo + 2);
    let html = '<div class="err-head">✗ 第 ' + lineNo + ' 行，第 ' + colNo + ' 列：' + escapeHtml(error.message) + '</div>';
    html += '<pre class="err-code">';
    for (let ln = from; ln <= to; ln++) {
        const content = lines[ln - 1] || '';
        html += '<div class="err-row' + (ln === lineNo ? ' err-row-active' : '') + '">';
        html += '<span class="err-ln">' + ln + '</span>';
        if (ln === lineNo) {
            const col = Math.max(0, Math.min(colNo - 1, content.length));
            const before = escapeHtml(content.slice(0, col));
            const hit = content.slice(col, col + 1);
            const after = escapeHtml(content.slice(col + 1));
            html += '<span class="err-src">' + before + '<span class="err-hit">' + (hit ? escapeHtml(hit) : ' ') + '</span>' + after + '</span>';
        } else {
            html += '<span class="err-src">' + escapeHtml(content) + '</span>';
        }
        html += '</div>';
    }
    html += '</pre>';
    box.innerHTML = html;
}

function concatBytes(...arrays) {
    const total = arrays.reduce((s, a) => s + a.length, 0);
    const out = new Uint8Array(total);
    let off = 0;
    for (const a of arrays) { out.set(a, off); off += a.length; }
    return out;
}

function pemToDer(pem) {
    const b64 = pem.replace(/-----[^-]+-----/g, '').replace(/\s/g, '');
    if (!b64) throw new Error('PEM 内容为空');
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes;
}

function derToPem(der, type) {
    const bytes = new Uint8Array(der);
    let bin = '';
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) {
        bin += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
    }
    const b64 = btoa(bin);
    const lines = b64.match(/.{1,64}/g) || [];
    return '-----BEGIN ' + type + '-----\n' + lines.join('\n') + '\n-----END ' + type + '-----';
}

function detectPemType(pem) {
    const m = pem.match(/-----BEGIN ([^-]+)-----/);
    return m ? m[1].trim() : null;
}

function encodeLength(len) {
    if (len < 0x80) return new Uint8Array([len]);
    const tmp = [];
    let n = len;
    while (n > 0) { tmp.unshift(n & 0xff); n >>>= 8; }
    return new Uint8Array([0x80 | tmp.length, ...tmp]);
}

function encodeTlv(tag, content) {
    const c = content instanceof Uint8Array ? content : new Uint8Array(content);
    const lenBytes = encodeLength(c.length);
    const out = new Uint8Array(1 + lenBytes.length + c.length);
    out[0] = tag;
    out.set(lenBytes, 1);
    out.set(c, 1 + lenBytes.length);
    return out;
}

const RSA_OID = new Uint8Array([0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01]);
const NULL_PRM = new Uint8Array([0x05, 0x00]);

function pkcs1PrivToPkcs8(der) {
    const algId = encodeTlv(0x30, concatBytes(RSA_OID, NULL_PRM));
    const version = new Uint8Array([0x02, 0x01, 0x00]);
    const octet = encodeTlv(0x04, der);
    return encodeTlv(0x30, concatBytes(version, algId, octet));
}

function pkcs1PubToSpki(der) {
    const algId = encodeTlv(0x30, concatBytes(RSA_OID, NULL_PRM));
    const bitStr = encodeTlv(0x03, concatBytes(new Uint8Array([0x00]), der));
    return encodeTlv(0x30, concatBytes(algId, bitStr));
}

function normalizePem(raw, expected) {
    const text = (raw || '').trim();
    if (!text) throw new Error('内容为空');
    const pubRe = /-----BEGIN ((?:RSA )?PUBLIC KEY)-----/;
    const pubEndRe = /-----END ((?:RSA )?PUBLIC KEY)-----/;
    const privRe = /-----BEGIN ((?:RSA )?PRIVATE KEY)-----/;
    const privEndRe = /-----END ((?:RSA )?PRIVATE KEY)-----/;
    const hasPub = pubRe.test(text) || pubEndRe.test(text);
    const hasPriv = privRe.test(text) || privEndRe.test(text);
    if (expected === 'private' && hasPub) throw new Error('私钥输入框中检测到公钥标记（PUBLIC KEY），请检查是否填错了位置');
    if (expected === 'public' && hasPriv) throw new Error('公钥输入框中检测到私钥标记（PRIVATE KEY），请检查是否填错了位置');
    const beginRe = expected === 'private' ? privRe : pubRe;
    const endRe = expected === 'private' ? privEndRe : pubEndRe;
    const defaultLabel = expected === 'private' ? 'PRIVATE KEY' : 'PUBLIC KEY';
    const beginMatch = text.match(beginRe);
    const endMatch = text.match(endRe);
    if (beginMatch && endMatch) return text;
    let label = defaultLabel;
    if (beginMatch) label = beginMatch[1];
    else if (endMatch) label = endMatch[1];
    const b64 = text.replace(/-----[^-]+-----/g, '').replace(/\s/g, '');
    if (!b64) throw new Error('未找到有效的密钥内容');
    const lines = b64.match(/.{1,64}/g).join('\n');
    return '-----BEGIN ' + label + '-----\n' + lines + '\n-----END ' + label + '-----';
}

async function importRsaPrivateKey(pem, hashAlgo = 'SHA-256') {
    const type = detectPemType(pem);
    let der = pemToDer(pem);
    if (type === 'RSA PRIVATE KEY') der = pkcs1PrivToPkcs8(der);
    else if (type !== 'PRIVATE KEY') throw new Error('未识别的私钥 PEM 类型："' + type + '"');
    try {
        return await crypto.subtle.importKey('pkcs8', der, { name: 'RSASSA-PKCS1-v1_5', hash: hashAlgo }, true, ['sign']);
    } catch (e) {
        if (e.name === 'NotSupportedError') {
            throw new Error('当前浏览器出于安全原因不再支持 ' + hashAlgo + ' 签名，请尝试更换浏览器（如 Firefox 或旧版 Chrome）。');
        }
        throw e;
    }
}

async function importRsaPublicKey(pem, hashAlgo = 'SHA-256') {
    const type = detectPemType(pem);
    let der = pemToDer(pem);
    if (type === 'RSA PUBLIC KEY') der = pkcs1PubToSpki(der);
    else if (type !== 'PUBLIC KEY') throw new Error('未识别的公钥 PEM 类型："' + type + '"');
    try {
        return await crypto.subtle.importKey('spki', der, { name: 'RSASSA-PKCS1-v1_5', hash: hashAlgo }, true, ['verify']);
    } catch (e) {
        if (e.name === 'NotSupportedError') {
            throw new Error('当前浏览器出于安全原因不再支持 ' + hashAlgo + ' 验签，请尝试更换浏览器（如 Firefox 或旧版 Chrome）。');
        }
        throw e;
    }
}

function jwkModulusBits(nB64Url) {
    const b64 = nB64Url.replace(/-/g, '+').replace(/_/g, '/');
    const pad = b64.length % 4 ? '='.repeat(4 - b64.length % 4) : '';
    const bin = atob(b64 + pad);
    let i = 0;
    while (i < bin.length && bin.charCodeAt(i) === 0) i++;
    if (i === bin.length) return 0;
    let first = bin.charCodeAt(i), bits = 0;
    while (first > 0) { bits++; first >>= 1; }
    return (bin.length - i - 1) * 8 + bits;
}

function md5(string) {
    function RotateLeft(lValue, iShiftBits) { return (lValue<<iShiftBits) | (lValue>>>(32-iShiftBits)); }
    function AddUnsigned(lX,lY) {
        var lX4,lY4,lX8,lY8,lResult;
        lX8 = (lX & 0x80000000); lY8 = (lY & 0x80000000);
        lX4 = (lX & 0x40000000); lY4 = (lY & 0x40000000);
        lResult = (lX & 0x3FFFFFFF)+(lY & 0x3FFFFFFF);
        if (lX4 & lY4) return (lResult ^ 0x80000000 ^ lX8 ^ lY8);
        if (lX4 | lY4) {
            if (lResult & 0x40000000) return (lResult ^ 0xC0000000 ^ lX8 ^ lY8);
            else return (lResult ^ 0x40000000 ^ lX8 ^ lY8);
        } else return (lResult ^ lX8 ^ lY8);
    }
    function F(x,y,z) { return (x & y) | ((~x) & z); }
    function G(x,y,z) { return (x & z) | (y & (~z)); }
    function H(x,y,z) { return (x ^ y ^ z); }
    function I(x,y,z) { return (y ^ (x | (~z))); }
    function FF(a,b,c,d,x,s,ac) { a = AddUnsigned(a, AddUnsigned(AddUnsigned(F(b, c, d), x), ac)); return AddUnsigned(RotateLeft(a, s), b); }
    function GG(a,b,c,d,x,s,ac) { a = AddUnsigned(a, AddUnsigned(AddUnsigned(G(b, c, d), x), ac)); return AddUnsigned(RotateLeft(a, s), b); }
    function HH(a,b,c,d,x,s,ac) { a = AddUnsigned(a, AddUnsigned(AddUnsigned(H(b, c, d), x), ac)); return AddUnsigned(RotateLeft(a, s), b); }
    function II(a,b,c,d,x,s,ac) { a = AddUnsigned(a, AddUnsigned(AddUnsigned(I(b, c, d), x), ac)); return AddUnsigned(RotateLeft(a, s), b); }
    function ConvertToWordArray(string) {
        var lWordCount;
        var lMessageLength = string.length;
        var lNumberOfWords_temp1=lMessageLength + 8;
        var lNumberOfWords_temp2=(lNumberOfWords_temp1-(lNumberOfWords_temp1 % 64))/64;
        var lNumberOfWords = (lNumberOfWords_temp2+1)*16;
        var lWordArray=Array(lNumberOfWords-1);
        var lBytePosition = 0;
        var lByteCount = 0;
        while ( lByteCount < lMessageLength ) {
            lWordCount = (lByteCount-(lByteCount % 4))/4;
            lBytePosition = (lByteCount % 4)*8;
            lWordArray[lWordCount] = (lWordArray[lWordCount] | (string.charCodeAt(lByteCount)<<lBytePosition));
            lByteCount++;
        }
        lWordCount = (lByteCount-(lByteCount % 4))/4;
        lBytePosition = (lByteCount % 4)*8;
        lWordArray[lWordCount] = lWordArray[lWordCount] | (0x80<<lBytePosition);
        lWordArray[lNumberOfWords-2] = lMessageLength<<3;
        lWordArray[lNumberOfWords-1] = lMessageLength>>>29;
        return lWordArray;
    }
    function WordToHex(lValue) {
        var WordToHexValue="",WordToHexValue_temp="",lByte,lCount;
        for (lCount = 0;lCount<=3;lCount++) {
            lByte = (lValue>>>(lCount*8)) & 255;
            WordToHexValue_temp = "0" + lByte.toString(16);
            WordToHexValue = WordToHexValue + WordToHexValue_temp.substr(WordToHexValue_temp.length-2,2);
        }
        return WordToHexValue;
    }
    function Utf8Encode(string) {
        string = string.replace(/\r\n/g,"\n");
        var utftext = "";
        for (var n = 0; n < string.length; n++) {
            var c = string.charCodeAt(n);
            if (c < 128) utftext += String.fromCharCode(c);
            else if((c > 127) && (c < 2048)) {
                utftext += String.fromCharCode((c >> 6) | 192);
                utftext += String.fromCharCode((c & 63) | 128);
            } else {
                utftext += String.fromCharCode((c >> 12) | 224);
                utftext += String.fromCharCode(((c >> 6) & 63) | 128);
                utftext += String.fromCharCode((c & 63) | 128);
            }
        }
        return utftext;
    }
    var x=Array(), k,AA,BB,CC,DD,a,b,c,d;
    var S11=7, S12=12, S13=17, S14=22, S21=5, S22=9, S23=14, S24=20;
    var S31=4, S32=11, S33=16, S34=23, S41=6, S42=10, S43=15, S44=21;
    string = Utf8Encode(string); x = ConvertToWordArray(string);
    a = 0x67452301; b = 0xEFCDAB89; c = 0x98BADCFE; d = 0x10325476;
    for (k=0;k<x.length;k+=16) {
        AA=a; BB=b; CC=c; DD=d;
        a=FF(a,b,c,d,x[k+0], S11,0xD76AA478); d=FF(d,a,b,c,x[k+1], S12,0xE8C7B756);
        c=FF(c,d,a,b,x[k+2], S13,0x242070DB); b=FF(b,c,d,a,x[k+3], S14,0xC1BDCEEE);
        a=FF(a,b,c,d,x[k+4], S11,0xF57C0FAF); d=FF(d,a,b,c,x[k+5], S12,0x4787C62A);
        c=FF(c,d,a,b,x[k+6], S13,0xA8304613); b=FF(b,c,d,a,x[k+7], S14,0xFD469501);
        a=FF(a,b,c,d,x[k+8], S11,0x698098D8); d=FF(d,a,b,c,x[k+9], S12,0x8B44F7AF);
        c=FF(c,d,a,b,x[k+10],S13,0xFFFF5BB1); b=FF(b,c,d,a,x[k+11],S14,0x895CD7BE);
        a=FF(a,b,c,d,x[k+12],S11,0x6B901122); d=FF(d,a,b,c,x[k+13],S12,0xFD987193);
        c=FF(c,d,a,b,x[k+14],S13,0xA679438E); b=FF(b,c,d,a,x[k+15],S14,0x49B40821);
        a=GG(a,b,c,d,x[k+1], S21,0xF61E2562); d=GG(d,a,b,c,x[k+6], S22,0xC040B340);
        c=GG(c,d,a,b,x[k+11],S23,0x265E5A51); b=GG(b,c,d,a,x[k+0], S24,0xE9B6C7AA);
        a=GG(a,b,c,d,x[k+5], S21,0xD62F105D); d=GG(d,a,b,c,x[k+10],S22,0x2441453);
        c=GG(c,d,a,b,x[k+15],S23,0xD8A1E681); b=GG(b,c,d,a,x[k+4], S24,0xE7D3FBC8);
        a=GG(a,b,c,d,x[k+9], S21,0x21E1CDE6); d=GG(d,a,b,c,x[k+14],S22,0xC33707D6);
        c=GG(c,d,a,b,x[k+3], S23,0xF4D50D87); b=GG(b,c,d,a,x[k+8], S24,0x455A14ED);
        a=GG(a,b,c,d,x[k+13],S21,0xA9E3E905); d=GG(d,a,b,c,x[k+2], S22,0xFCEFA3F8);
        c=GG(c,d,a,b,x[k+7], S23,0x676F02D9); b=GG(b,c,d,a,x[k+12],S24,0x8D2A4C8A);
        a=HH(a,b,c,d,x[k+5], S31,0xFFFA3942); d=HH(d,a,b,c,x[k+8], S32,0x8771F681);
        c=HH(c,d,a,b,x[k+11],S33,0x6D9D6122); b=HH(b,c,d,a,x[k+14],S34,0xFDE5380C);
        a=HH(a,b,c,d,x[k+1], S31,0xA4BEEA44); d=HH(d,a,b,c,x[k+4], S32,0x4BDECFA9);
        c=HH(c,d,a,b,x[k+7], S33,0xF6BB4B60); b=HH(b,c,d,a,x[k+10],S34,0xBEBFBC70);
        a=HH(a,b,c,d,x[k+13],S31,0x289B7EC6); d=HH(d,a,b,c,x[k+0], S32,0xEAA127FA);
        c=HH(c,d,a,b,x[k+3], S33,0xD4EF3085); b=HH(b,c,d,a,x[k+6], S34,0x4881D05);
        a=HH(a,b,c,d,x[k+9], S31,0xD9D4D039); d=HH(d,a,b,c,x[k+12],S32,0xE6DB99E5);
        c=HH(c,d,a,b,x[k+15],S33,0x1FA27CF8); b=HH(b,c,d,a,x[k+2], S34,0xC4AC5665);
        a=II(a,b,c,d,x[k+0], S41,0xF4292244); d=II(d,a,b,c,x[k+7], S42,0x432AFF97);
        c=II(c,d,a,b,x[k+14],S43,0xAB9423A7); b=II(b,c,d,a,x[k+5], S44,0xFC93A039);
        a=II(a,b,c,d,x[k+12],S41,0x655B59C3); d=II(d,a,b,c,x[k+3], S42,0x8F0CCC92);
        c=II(c,d,a,b,x[k+10],S43,0xFFEFF47D); b=II(b,c,d,a,x[k+1], S44,0x85845DD1);
        a=II(a,b,c,d,x[k+8], S41,0x6FA87E4F); d=II(d,a,b,c,x[k+15],S42,0xFE2CE6E0);
        c=II(c,d,a,b,x[k+6], S43,0xA3014314); b=II(b,c,d,a,x[k+13],S44,0x4E0811A1);
        a=II(a,b,c,d,x[k+4], S41,0xF7537E82); d=II(d,a,b,c,x[k+11],S42,0xBD3AF235);
        c=II(c,d,a,b,x[k+2], S43,0x2AD7D2BB); b=II(b,c,d,a,x[k+9], S44,0xEB86D391);
        a=AddUnsigned(a,AA); b=AddUnsigned(b,BB); c=AddUnsigned(c,CC); d=AddUnsigned(d,DD);
    }
    return (WordToHex(a)+WordToHex(b)+WordToHex(c)+WordToHex(d)).toUpperCase();
}

function checkBrackets(tokens, text, cfg) {
    const stack = [];
    for (const tk of tokens) {
        if (tk.t !== 'punc') continue;
        const r = tk.raw;
        if (cfg.open.indexOf(r) >= 0) stack.push(tk);
        else if (cfg.close.indexOf(r) >= 0) {
            if (!stack.length) throw new FormatError('多余的 "' + r + '"', tk.start, text);
            const top = stack[stack.length - 1];
            if (cfg.map[r] !== top.raw) throw new FormatError('"' + r + '" 与前面的 "' + top.raw + '" 不匹配', tk.start, text);
            stack.pop();
        }
    }
    if (stack.length) {
        const top = stack[stack.length - 1];
        throw new FormatError('"' + top.raw + '" 未闭合', top.start, text);
    }
}

function parseJsonStrict(text) {
    let i = 0;
    let level = 0;
    const n = text.length;
    const err = (msg, idx) => { throw new FormatError(msg, idx == null ? i : idx, text); };
    const ws = () => { while (i < n && ' \t\n\r'.indexOf(text[i]) >= 0) i++; };

    function parseString() {
        const start = i; i++;
        while (i < n) {
            const c = text[i];
            if (c === '\\') {
                i++; const e = text[i];
                if (e === 'u') {
                    i++;
                    for (let k = 0; k < 4; k++) { if (!/[0-9a-fA-F]/.test(text[i] || '')) err('非法的 \\u 转义', i); i++; }
                } else if (e !== undefined && '"\\/bfnrt'.indexOf(e) >= 0) { i++; }
                else { err('非法的转义字符 "\\' + (e || '') + '"', i - 1); }
            } else if (c === '"') { i++; return JSON.parse(text.slice(start, i)); }
            else if (c === '\n' || c === '\r') { err('字符串中不能包含换行', start); }
            else { i++; }
        }
        err('字符串未闭合，缺少结束的 "', start);
    }

    function parseNumber() {
        const start = i;
        if (text[i] === '-') i++;
        if (text[i] === '0') i++;
        else if (text[i] >= '1' && text[i] <= '9') { while (i < n && text[i] >= '0' && text[i] <= '9') i++; }
        else err('非法的数字', start);
        if (text[i] === '.') {
            i++; if (!(text[i] >= '0' && text[i] <= '9')) err('小数点后缺少数字', i);
            while (i < n && text[i] >= '0' && text[i] <= '9') i++;
        }
        if (text[i] === 'e' || text[i] === 'E') {
            i++; if (text[i] === '+' || text[i] === '-') i++;
            if (!(text[i] >= '0' && text[i] <= '9')) err('指数部分缺少数字', i);
            while (i < n && text[i] >= '0' && text[i] <= '9') i++;
        }
        return Number(text.slice(start, i));
    }

    function parseObject() {
        level++;
        i++; const obj = {}; ws();
        if (text[i] === '}') { i++; level--; return obj; }
        while (true) {
            ws();
            if (text[i] !== '"') err('对象的键必须是用双引号包裹的字符串', i);
            const key = parseString(); ws();
            if (level === 1 && key === 'sign' && Object.prototype.hasOwnProperty.call(obj, 'sign')) {
                err('最外层存在多个 sign 字段，无法确定唯一签名', i);
            }
            if (text[i] !== ':') err('键之后期望 ":"', i);
            i++; obj[key] = parseValue(); ws();
            if (text[i] === ',') { i++; continue; }
            if (text[i] === '}') { i++; level--; return obj; }
            err('期望 "," 或 "}"', i);
        }
    }

    function parseArray() {
        level++;
        i++; const arr = []; ws();
        if (text[i] === ']') { i++; level--; return arr; }
        while (true) {
            arr.push(parseValue()); ws();
            if (text[i] === ',') { i++; continue; }
            if (text[i] === ']') { i++; level--; return arr; }
            err('期望 "," 或 "]"', i);
        }
    }

    function parseValue() {
        ws();
        if (i >= n) err('意外的结束：期望一个值', i);
        const c = text[i];
        if (c === '{') return parseObject();
        if (c === '[') return parseArray();
        if (c === '"') return parseString();
        if (c === '-' || (c >= '0' && c <= '9')) return parseNumber();
        if (text.startsWith('true', i)) { i += 4; return true; }
        if (text.startsWith('false', i)) { i += 5; return false; }
        if (text.startsWith('null', i)) { i += 4; return null; }
        err('意外的字符 "' + c + '"', i);
    }

    const value = parseValue(); ws();
    if (i < n) err('值之后存在多余内容', i);
    return value;
}

/* ============================================================
 * 支付树序列化（encrypt.html / sign.html 共用）
 * ============================================================ */
function buildPaytreeString(obj) {
    if (obj === null || obj === undefined) return '';
    if (typeof obj !== 'object') return String(obj);
    if (Array.isArray(obj)) {
        if (obj.length === 0) return '[]';
        return '[' + obj.map(item => {
            if (typeof item === 'object' && item !== null) {
                if (Array.isArray(item)) return buildPaytreeString(item);
                return '{' + buildObjectStr(item) + '}';
            }
            return String(item);
        }).join(',') + ']';
    }
    return '{' + buildObjectStr(obj) + '}';
}

function buildObjectStr(obj) {
    const keys = Object.keys(obj).sort((a, b) => {
        const la = a.toLowerCase(), lb = b.toLowerCase();
        if (la < lb) return -1;
        if (la > lb) return 1;
        return 0;
    });
    const pairs = [];
    for (const k of keys) {
        if (k === 'sign') continue;
        const v = obj[k];
        if (v === null) continue;
        if (typeof v === 'object') {
            if (Array.isArray(v)) {
                pairs.push(k + '=' + buildPaytreeString(v));
            } else {
                if (Object.keys(v).length === 0) {
                    pairs.push(k + '={}');
                } else {
                    pairs.push(k + '={' + buildObjectStr(v) + '}');
                }
            }
        } else {
            pairs.push(k + '=' + String(v));
        }
    }
    return pairs.join('&');
}

/* ============================================================
 * 通用工具：拷贝文本（带 fallback）、按模块 id 取作用域
 * ============================================================ */
async function copyText(text) {
    try {
        await navigator.clipboard.writeText(text);
        return true;
    } catch (_) {
        try {
            const ta = document.createElement('textarea');
            ta.value = text;
            ta.style.position = 'fixed';
            ta.style.left = '-9999px';
            ta.style.top = '0';
            document.body.appendChild(ta);
            ta.focus();
            ta.select();
            const ok = document.execCommand('copy');
            document.body.removeChild(ta);
            return ok;
        } catch (__) {
            return false;
        }
    }
}

function scopeFor(moduleId) {
    return document.getElementById('view-' + moduleId) || document;
}

window.Toolbox = {
    QR_MAX_LENGTH, RANDOM_NUM_MAX_COUNT,
    $, $$, escapeHtml, indexToLineCol, FormatError,
    setStatusEl, renderErrorPanel, concatBytes, pemToDer, derToPem,
    detectPemType, encodeLength, encodeTlv, pkcs1PrivToPkcs8, pkcs1PubToSpki,
    normalizePem, importRsaPrivateKey, importRsaPublicKey, jwkModulusBits,
    md5, checkBrackets, parseJsonStrict,
    copyText, scopeFor, buildObjectStr, buildPaytreeString
};