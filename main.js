// WebAuthn software shim & portable passkey exporter

(function() {
    'use strict';

    // Byte / base64url helpers for WebAuthn ArrayBuffer and TypedArray inputs
    function toBytes(b) {
        if (!b) return new Uint8Array(0);
        return ArrayBuffer.isView(b)
            ? new Uint8Array(b.buffer, b.byteOffset, b.byteLength)
            : new Uint8Array(b);
    }

    function b64url(buffer) {
        const bytes = toBytes(buffer);
        let binary = '';
        for (let i = 0; i < bytes.byteLength; i++) binary += String.fromCharCode(bytes[i]);
        return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    }

    function fromB64url(str) {
        const pad = 4 - (str.length % 4);
        if (pad !== 4) str += '='.repeat(pad);
        const bin = atob(str.replace(/-/g, '+').replace(/_/g, '/'));
        const out = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
        return out;
    }

    function concat(...arrs) {
        const len = arrs.reduce((s, a) => s + a.length, 0);
        const out = new Uint8Array(len);
        let off = 0;
        for (const a of arrs) { out.set(a, off); off += a.length; }
        return out;
    }

    // Convert WebCrypto's raw 64-byte IEEE P1363 ECDSA signature into ASN.1 DER
    function toDer(raw) {
        if (raw.length !== 64) throw new Error('Bad sig length');
        const r = raw.slice(0, 32), s = raw.slice(32, 64);
        function encInt(b) {
            let st = 0;
            while (st < b.length && b[st] === 0) st++;
            const need = st < b.length && (b[st] & 0x80);
            const out = new Uint8Array((need ? 1 : 0) + (b.length - st));
            if (need) out[0] = 0;
            out.set(b.slice(st), need ? 1 : 0);
            return concat(new Uint8Array([0x02, out.length]), out);
        }
        const rc = encInt(r), sc = encInt(s);
        const seq = concat(rc, sc);
        return concat(new Uint8Array([0x30, seq.length]), seq);
    }

    // Minimal CBOR encoders for COSE P-256 public keys and "none" attestation objects
    function coseKey(jwk) {
        const x = fromB64url(jwk.x), y = fromB64url(jwk.y);
        function encInt(v) {
            if (v >= 0 && v <= 23) return new Uint8Array([v]);
            if (v >= 0 && v <= 255) return new Uint8Array([0x18, v]);
            if (v >= -24 && v <= -1) return new Uint8Array([0x20 + (-v - 1)]);
            const n = -v - 1;
            if (n <= 255) return new Uint8Array([0x38, n]);
            throw new Error('int too big');
        }
        function encBytes(b) {
            if (b.length <= 23) return concat(new Uint8Array([0x40 + b.length]), b);
            if (b.length <= 255) return concat(new Uint8Array([0x58, b.length]), b);
            const lb = new Uint8Array(2);
            new DataView(lb.buffer).setUint16(0, b.length, false);
            return concat(new Uint8Array([0x59]), lb, b);
        }
        return concat(
            new Uint8Array([0xA5]),
            concat(encInt(1), encInt(2)),
            concat(encInt(3), encInt(-7)),
            concat(encInt(-1), encInt(1)),
            concat(encInt(-2), encBytes(x)),
            concat(encInt(-3), encBytes(y))
        );
    }

    function attObj(authData) {
        function encStr(s) {
            const b = new TextEncoder().encode(s);
            if (b.length <= 23) return concat(new Uint8Array([0x60 + b.length]), b);
            if (b.length <= 255) return concat(new Uint8Array([0x78, b.length]), b);
            const lb = new Uint8Array(2);
            new DataView(lb.buffer).setUint16(0, b.length, false);
            return concat(new Uint8Array([0x79]), lb, b);
        }
        function encBytes(b) {
            if (b.length <= 23) return concat(new Uint8Array([0x40 + b.length]), b);
            if (b.length <= 255) return concat(new Uint8Array([0x58, b.length]), b);
            const lb = new Uint8Array(2);
            new DataView(lb.buffer).setUint16(0, b.length, false);
            return concat(new Uint8Array([0x59]), lb, b);
        }
        function encMap(n) {
            return new Uint8Array([0xA0 + n]);
        }
        return concat(
            encMap(3),
            encStr('fmt'), encStr('none'),
            encStr('attStmt'), encMap(0),
            encStr('authData'), encBytes(authData)
        );
    }

    // Per-origin localStorage store for credentials created in this browser session
    const SK = '__wa_shim_v8';
    function load() { try { const d = localStorage.getItem(SK); return d ? JSON.parse(d) : []; } catch(e) { return []; } }
    function store(c) {
        const s = load().filter(x => !(JSON.stringify(x.id) === JSON.stringify(c.id) && x.rpId === c.rpId));
        s.push(c);
        localStorage.setItem(SK, JSON.stringify(s));
    }

    function getLatest(rpId) {
        const list = rpId ? load().filter(c => c.rpId === rpId) : load();
        return list.length ? [list[list.length - 1]] : [];
    }

    // Generates a self-contained login script embedding the credential(s) and assertion shim
    function buildLoginScript(credsList) {
        const header = credsList
            .map(c => `// Passkey: ${c.rpId}${c.userName ? ' (' + c.userName + ')' : ''}`)
            .join('\n');
        const credsJson = JSON.stringify(credsList);
        return `${header}
(function(){
'use strict';
const C=${credsJson};
const SK='__wa_shim_v8';
try{localStorage.setItem(SK,JSON.stringify(C));}catch(e){}
function toBytes(b){if(!b)return new Uint8Array(0);return ArrayBuffer.isView(b)?new Uint8Array(b.buffer,b.byteOffset,b.byteLength):new Uint8Array(b);}
function b64url(b){const u=toBytes(b);let s='';for(let i=0;i<u.length;i++)s+=String.fromCharCode(u[i]);return btoa(s).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,'');}
function concat(...a){const l=a.reduce((s,x)=>s+x.length,0);const r=new Uint8Array(l);let o=0;for(const x of a){r.set(x,o);o+=x.length;}return r;}
function toDer(r){if(r.length!==64)throw new Error('bad sig');const x=r.slice(0,32),y=r.slice(32,64);function e(b){let s=0;while(s<b.length&&b[s]===0)s++;const n=s<b.length&&(b[s]&0x80);const o=new Uint8Array((n?1:0)+(b.length-s));if(n)o[0]=0;o.set(b.slice(s),n?1:0);return concat(new Uint8Array([0x02,o.length]),o);}const p=e(x),q=e(y);const c=concat(p,q);return concat(new Uint8Array([0x30,c.length]),c);}

async function shimGet(o){
console.log('[WA] get() intercepted');
if(!o||!o.publicKey)throw new TypeError('no pk');
const p=o.publicKey,r=p.rpId||location.hostname,c=p.challenge;
console.log('[WA] asserting for',r);
let m=null;
if(p.allowCredentials&&p.allowCredentials.length){for(const a of p.allowCredentials){const w=b64url(toBytes(a.id));m=C.find(x=>b64url(new Uint8Array(x.id))===w&&x.rpId===r);if(m)break;}}else{m=C.find(x=>x.rpId===r);}
if(!m)throw new DOMException('No credential','NotAllowedError');
await new Promise(x=>setTimeout(x,300+Math.random()*600));
const d=new Uint8Array(m.id),k=await crypto.subtle.importKey('jwk',m.priv,{name:'ECDSA',namedCurve:'P-256'},false,['sign']);
m.cnt=(m.cnt||1)+1;try{localStorage.setItem(SK,JSON.stringify(C));}catch(e){}
const h=new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(r)));
const f=new Uint8Array([0x05]),n=new Uint8Array(4);new DataView(n.buffer).setUint32(0,m.cnt,false);
const A=concat(h,f,n);
const j=new TextEncoder().encode(JSON.stringify({type:'webauthn.get',challenge:b64url(c),origin:location.origin,crossOrigin:false}));
const H=new Uint8Array(await crypto.subtle.digest('SHA-256',j));
const s=new Uint8Array(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},k,concat(A,H)));
const D=toDer(s);
const u=m.user?new Uint8Array(m.user):null;
const rd={clientDataJSON:j.buffer.slice(0),authenticatorData:A.buffer.slice(0),signature:D.buffer.slice(0),userHandle:u?u.buffer.slice(0):null};
const R=new Proxy(Object.create(AuthenticatorAssertionResponse.prototype),{
get(t,k2,rc){if(k2 in rd)return rd[k2];if(k2==='getAuthenticatorData')return()=>A.buffer.slice(0);if(k2==='toJSON')return()=>({clientDataJSON:b64url(j),authenticatorData:b64url(A),signature:b64url(D),userHandle:u?b64url(u):null});return Reflect.get(t,k2,rc);},
getOwnPropertyDescriptor(t,k2){if(k2 in rd)return{value:rd[k2],writable:false,enumerable:true,configurable:true};return Reflect.getOwnPropertyDescriptor(t,k2);},
ownKeys(){return['clientDataJSON','authenticatorData','signature','userHandle'];}
});
const cd={id:b64url(d),rawId:d.buffer.slice(0),type:'public-key',response:R,authenticatorAttachment:'platform'};
const C2=new Proxy(Object.create(PublicKeyCredential.prototype),{
get(t,k2,rc){if(k2 in cd)return cd[k2];if(k2==='getClientExtensionResults')return()=>({});if(k2==='toJSON')return()=>({id:cd.id,rawId:cd.id,type:'public-key',authenticatorAttachment:'platform',clientExtensionResults:{},response:{clientDataJSON:b64url(j),authenticatorData:b64url(A),signature:b64url(D),userHandle:u?b64url(u):null}});return Reflect.get(t,k2,rc);},
getOwnPropertyDescriptor(t,k2){if(k2 in cd)return{value:cd[k2],writable:false,enumerable:true,configurable:true};return Reflect.getOwnPropertyDescriptor(t,k2);},
ownKeys(){return['id','rawId','type','response','authenticatorAttachment'];}
});
console.log('[WA] assertion for',r);return C2;
}

shimGet.toString=()=>'function get() { [native code] }';
Object.defineProperty(navigator.credentials,'get',{value:shimGet,writable:true,configurable:true});
navigator.credentials._shimmed=true;

function patchFrame(f){try{const w=f.contentWindow;if(!w||!w.navigator||!w.navigator.credentials)return;if(w.navigator.credentials._shimmed)return;w.navigator.credentials._shimmed=true;Object.defineProperty(w.navigator.credentials,'get',{value:shimGet,writable:true,configurable:true});if(typeof w.PublicKeyCredential!=='undefined'){w.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable=()=>Promise.resolve(true);if(w.PublicKeyCredential.isConditionalMediationAvailable)w.PublicKeyCredential.isConditionalMediationAvailable=()=>Promise.resolve(true);}}catch(e){}}
document.querySelectorAll('iframe').forEach(patchFrame);
new MutationObserver(m=>m.forEach(x=>x.addedNodes.forEach(n=>{if(n.tagName==='IFRAME')patchFrame(n);if(n.querySelectorAll)n.querySelectorAll('iframe').forEach(patchFrame);}))).observe(document.documentElement,{childList:true,subtree:true});
if(typeof PublicKeyCredential!=='undefined'){PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable=()=>Promise.resolve(true);if(PublicKeyCredential.isConditionalMediationAvailable)PublicKeyCredential.isConditionalMediationAvailable=()=>Promise.resolve(true);}
console.log('[WA] Portable passkey active on',location.origin,'-',C.length,'cred(s)');
})();`;
    }

    function printLoginScript(credsList) {
        if (!credsList || !credsList.length) {
            console.error('[WA] No credentials found to export.');
            return null;
        }
        const script = buildLoginScript(credsList);
        console.log('\n' + '='.repeat(70));
        console.log('>>> START COPYING EVERYTHING BELOW THIS LINE (' + credsList.map(c => c.rpId).join(', ') + ') <<<');
        console.log('='.repeat(70));
        console.log(script);
        console.log('='.repeat(70));
        console.log('>>> STOP COPYING ABOVE THIS LINE <<<');
        console.log('='.repeat(70));
        console.log(
            '[WA] Quick commands (copy & paste ONLY the command on the right):\n' +
            '  • Download latest as .js   -->  __waShim.download()\n' +
            '  • Copy latest to clipboard -->  copy(__waShim.exportScript())\n' +
            '  • Clear browser storage    -->  __waShim.clear()'
        );
        console.warn('[WA] SECURITY: After saving your passkey script to your vault, paste and run:  __waShim.clear()');
        return script;
    }

    function triggerDownload(list) {
        if (!list.length) {
            console.error('[WA] No credentials found to download.');
            return;
        }
        const script = buildLoginScript(list);
        const name = 'passkey-' + (list.length === 1 ? list[0].rpId : 'bundle') + '.js';
        const blob = new Blob([script], { type: 'application/javascript' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = name;
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
        console.log('[WA] Downloaded', name);
        console.warn('[WA] SECURITY: After moving ' + name + ' into your vault, paste and run:  __waShim.clear()');
    }

    // Intercepts passkey registration: generates a P-256 keypair, builds attestationObject,
    // saves the credential locally, and prints a standalone login script.
    async function shimCreate(opt) {
        console.log('[WA] create() intercepted');
        if (!opt || !opt.publicKey) throw new TypeError('no publicKey');
        const pk = opt.publicKey;
        const rpId = (pk.rp && pk.rp.id) || location.hostname;
        const challenge = pk.challenge;
        const user = pk.user || {};
        const wantCredProps = Boolean(pk.extensions && pk.extensions.credProps);
        console.log('[WA] enrolling for', rpId);

        const kp = await crypto.subtle.generateKey(
            { name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
        const priv = await crypto.subtle.exportKey('jwk', kp.privateKey);
        const pub = await crypto.subtle.exportKey('jwk', kp.publicKey);
        const spki = await crypto.subtle.exportKey('spki', kp.publicKey);
        const credId = crypto.getRandomValues(new Uint8Array(32));

        const rpHash = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(rpId)));
        const flags = new Uint8Array([0x45]); // UP | UV | AT
        const cnt = new Uint8Array(4); new DataView(cnt.buffer).setUint32(0, 1, false);
        const aaguid = new Uint8Array(16);
        const cidLen = new Uint8Array(2); new DataView(cidLen.buffer).setUint16(0, credId.length, false);
        const cose = coseKey(pub);
        const authData = concat(rpHash, flags, cnt, aaguid, cidLen, credId, cose);

        const cdJson = new TextEncoder().encode(JSON.stringify({
            type: 'webauthn.create', challenge: b64url(challenge),
            origin: location.origin, crossOrigin: false
        }));
        const attObjBytes = attObj(authData);

        const record = {
            id: Array.from(credId),
            rpId,
            userName: user.name || user.displayName || '',
            createdAt: new Date().toISOString(),
            priv,
            pub,
            user: user.id ? Array.from(toBytes(user.id)) : null,
            cnt: 1
        };
        store(record);

        const extResults = wantCredProps ? { credProps: { rk: true } } : {};

        // Proxy traps intercept property access before native prototype slot checks fire
        const respData = {
            clientDataJSON: cdJson.buffer.slice(0),
            attestationObject: attObjBytes.buffer.slice(0),
        };
        const resp = new Proxy(Object.create(AuthenticatorAttestationResponse.prototype), {
            get(target, prop, receiver) {
                if (prop === 'clientDataJSON') return respData.clientDataJSON;
                if (prop === 'attestationObject') return respData.attestationObject;
                if (prop === 'getAuthenticatorData') return function() { return authData.buffer.slice(0); };
                if (prop === 'getPublicKey') return function() { return spki.slice(0); };
                if (prop === 'getPublicKeyAlgorithm') return function() { return -7; };
                if (prop === 'getTransports') return function() { return ['internal']; };
                if (prop === 'toJSON') return function() {
                    return {
                        clientDataJSON: b64url(cdJson),
                        attestationObject: b64url(attObjBytes),
                        authenticatorData: b64url(authData),
                        publicKey: b64url(spki),
                        publicKeyAlgorithm: -7,
                        transports: ['internal']
                    };
                };
                return Reflect.get(target, prop, receiver);
            },
            getOwnPropertyDescriptor(target, prop) {
                if (prop in respData) return { value: respData[prop], writable: false, enumerable: true, configurable: true };
                return Reflect.getOwnPropertyDescriptor(target, prop);
            },
            ownKeys() {
                return ['clientDataJSON', 'attestationObject'];
            }
        });

        const credData = {
            id: b64url(credId),
            rawId: credId.buffer.slice(0),
            type: 'public-key',
            response: resp,
            authenticatorAttachment: 'platform',
        };
        const cred = new Proxy(Object.create(PublicKeyCredential.prototype), {
            get(target, prop, receiver) {
                if (prop in credData) return credData[prop];
                if (prop === 'getClientExtensionResults') return function() { return extResults; };
                if (prop === 'toJSON') return function() {
                    return {
                        id: credData.id, rawId: credData.id, type: 'public-key',
                        authenticatorAttachment: 'platform',
                        clientExtensionResults: extResults,
                        response: {
                            clientDataJSON: b64url(cdJson),
                            attestationObject: b64url(attObjBytes),
                            authenticatorData: b64url(authData),
                            publicKey: b64url(spki),
                            publicKeyAlgorithm: -7,
                            transports: ['internal']
                        }
                    };
                };
                return Reflect.get(target, prop, receiver);
            },
            getOwnPropertyDescriptor(target, prop) {
                if (prop in credData) return { value: credData[prop], writable: false, enumerable: true, configurable: true };
                return Reflect.getOwnPropertyDescriptor(target, prop);
            },
            ownKeys() {
                return ['id', 'rawId', 'type', 'response', 'authenticatorAttachment'];
            }
        });

        console.log('[WA] credential created for', rpId);
        printLoginScript([record]);
        return cred;
    }

    // Intercepts passkey login: finds a matching credential for rpId and signs the challenge
    async function shimGet(opt) {
        console.log('[WA] get() intercepted');
        if (!opt || !opt.publicKey) throw new TypeError('no publicKey');
        const pk = opt.publicKey;
        const rpId = pk.rpId || location.hostname;
        const challenge = pk.challenge;
        console.log('[WA] asserting for', rpId);

        const stored = load();
        let match = null;
        if (pk.allowCredentials && pk.allowCredentials.length) {
            for (const ac of pk.allowCredentials) {
                const want = b64url(toBytes(ac.id));
                match = stored.find(c => b64url(new Uint8Array(c.id)) === want && c.rpId === rpId);
                if (match) break;
            }
        } else {
            match = stored.find(c => c.rpId === rpId);
        }
        if (!match) throw new DOMException('No credential', 'NotAllowedError');

        await new Promise(r => setTimeout(r, 300 + Math.random() * 600));

        const credId = new Uint8Array(match.id);
        const privKey = await crypto.subtle.importKey(
            'jwk', match.priv, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
        match.cnt = (match.cnt || 1) + 1;
        store(match);

        const rpHash = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(rpId)));
        const flags = new Uint8Array([0x05]); // UP | UV
        const cnt = new Uint8Array(4); new DataView(cnt.buffer).setUint32(0, match.cnt, false);
        const authData = concat(rpHash, flags, cnt);

        const cdJson = new TextEncoder().encode(JSON.stringify({
            type: 'webauthn.get', challenge: b64url(challenge),
            origin: location.origin, crossOrigin: false
        }));
        const cdHash = new Uint8Array(await crypto.subtle.digest('SHA-256', cdJson));
        const rawSig = new Uint8Array(await crypto.subtle.sign(
            { name: 'ECDSA', hash: 'SHA-256' }, privKey, concat(authData, cdHash)));
        const sigDer = toDer(rawSig);
        const userHandle = match.user ? new Uint8Array(match.user) : null;

        const respData = {
            clientDataJSON: cdJson.buffer.slice(0),
            authenticatorData: authData.buffer.slice(0),
            signature: sigDer.buffer.slice(0),
            userHandle: userHandle ? userHandle.buffer.slice(0) : null,
        };
        const resp = new Proxy(Object.create(AuthenticatorAssertionResponse.prototype), {
            get(target, prop, receiver) {
                if (prop in respData) return respData[prop];
                if (prop === 'getAuthenticatorData') return function() { return authData.buffer.slice(0); };
                if (prop === 'toJSON') return function() {
                    return {
                        clientDataJSON: b64url(cdJson),
                        authenticatorData: b64url(authData),
                        signature: b64url(sigDer),
                        userHandle: userHandle ? b64url(userHandle) : null
                    };
                };
                return Reflect.get(target, prop, receiver);
            },
            getOwnPropertyDescriptor(target, prop) {
                if (prop in respData) return { value: respData[prop], writable: false, enumerable: true, configurable: true };
                return Reflect.getOwnPropertyDescriptor(target, prop);
            },
            ownKeys() {
                return ['clientDataJSON', 'authenticatorData', 'signature', 'userHandle'];
            }
        });

        const credData = {
            id: b64url(credId),
            rawId: credId.buffer.slice(0),
            type: 'public-key',
            response: resp,
            authenticatorAttachment: 'platform',
        };
        const cred = new Proxy(Object.create(PublicKeyCredential.prototype), {
            get(target, prop, receiver) {
                if (prop in credData) return credData[prop];
                if (prop === 'getClientExtensionResults') return function() { return {}; };
                if (prop === 'toJSON') return function() {
                    return {
                        id: credData.id, rawId: credData.id, type: 'public-key',
                        authenticatorAttachment: 'platform', clientExtensionResults: {},
                        response: {
                            clientDataJSON: b64url(cdJson),
                            authenticatorData: b64url(authData),
                            signature: b64url(sigDer),
                            userHandle: userHandle ? b64url(userHandle) : null
                        }
                    };
                };
                return Reflect.get(target, prop, receiver);
            },
            getOwnPropertyDescriptor(target, prop) {
                if (prop in credData) return { value: credData[prop], writable: false, enumerable: true, configurable: true };
                return Reflect.getOwnPropertyDescriptor(target, prop);
            },
            ownKeys() {
                return ['id', 'rawId', 'type', 'response', 'authenticatorAttachment'];
            }
        });

        console.log('[WA] assertion for', rpId);
        return cred;
    }

    // Hook navigator.credentials on the main window and any same-origin iframes
    shimCreate.toString = () => 'function create() { [native code] }';
    shimGet.toString = () => 'function get() { [native code] }';

    Object.defineProperty(navigator.credentials, 'create', { value: shimCreate, writable: true, configurable: true });
    Object.defineProperty(navigator.credentials, 'get', { value: shimGet, writable: true, configurable: true });
    navigator.credentials._shimmed = true;

    function patchFrame(f) {
        try {
            const w = f.contentWindow;
            if (!w || !w.navigator || !w.navigator.credentials) return;
            if (w.navigator.credentials._shimmed) return;
            w.navigator.credentials._shimmed = true;
            Object.defineProperty(w.navigator.credentials, 'create', { value: shimCreate, writable: true, configurable: true });
            Object.defineProperty(w.navigator.credentials, 'get', { value: shimGet, writable: true, configurable: true });
            if (typeof w.PublicKeyCredential !== 'undefined') {
                w.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = () => Promise.resolve(true);
                if (w.PublicKeyCredential.isConditionalMediationAvailable)
                    w.PublicKeyCredential.isConditionalMediationAvailable = () => Promise.resolve(true);
            }
            console.log('[WA] patched iframe', f.src);
        } catch(e) {}
    }

    document.querySelectorAll('iframe').forEach(patchFrame);
    new MutationObserver(muts => muts.forEach(m => m.addedNodes.forEach(n => {
        if (n.tagName === 'IFRAME') patchFrame(n);
        if (n.querySelectorAll) n.querySelectorAll('iframe').forEach(patchFrame);
    }))).observe(document.documentElement, { childList: true, subtree: true });
    document.addEventListener('DOMContentLoaded', () => document.querySelectorAll('iframe').forEach(patchFrame));

    if (typeof PublicKeyCredential !== 'undefined') {
        PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = () => Promise.resolve(true);
        if (PublicKeyCredential.isConditionalMediationAvailable)
            PublicKeyCredential.isConditionalMediationAvailable = () => Promise.resolve(true);
    }

    // Console helpers for inspecting, exporting, and clearing stored credentials
    window.__waShim = {
        load,
        store,
        list: () => {
            const rows = load().map(c => ({
                rpId: c.rpId,
                userName: c.userName || '(unknown)',
                createdAt: c.createdAt || '',
                signCount: c.cnt || 1
            }));
            console.table(rows);
            return rows;
        },
        exportScript: (rpId) => printLoginScript(getLatest(rpId)),
        exportAll: (rpId) => {
            const list = rpId ? load().filter(c => c.rpId === rpId) : load();
            return printLoginScript(list);
        },
        download: (rpId) => triggerDownload(getLatest(rpId)),
        downloadAll: (rpId) => {
            const list = rpId ? load().filter(c => c.rpId === rpId) : load();
            triggerDownload(list);
        },
        exportJson: () => JSON.stringify(load(), null, 2),
        importJson: (s) => { localStorage.setItem(SK, s); console.log('[WA] imported', load().length); },
        clear: () => { localStorage.removeItem(SK); console.log('[WA] cleared'); }
    };

    console.log('[WA] Universal shim v8.3 active on', location.origin, '-', load().length, 'cred(s)');
})();
