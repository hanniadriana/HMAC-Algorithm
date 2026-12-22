import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.awt.Desktop;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.Executors;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * CSF3233 Cybersecurity - Group Project
 * Algorithm: HMAC (Hash-based Message Authentication Code, RFC 2104 / FIPS 198-1)
 * Version  : STORY WEB APP (option 2) - Alice, Bob and Mallory
 *
 * HMAC(K, m) = H( (K' XOR opad) || H( (K' XOR ipad) || m ) )
 *
 * What it does:
 *   Java starts a small web server on this computer and opens an interactive web page.
 *   The page tells the story of Alice sending a message to Bob while Mallory (an attacker)
 *   tries to change it. Every HMAC value shown on the page is calculated by the Java method
 *   hmac() below (our own implementation of RFC 2104), through the address /api/hmac.
 *
 * How to use:
 *   1. Run this file (NetBeans: Shift+F6). The browser opens http://localhost:8080
 *      (or the next free port, see the Output window).
 *   2. Choose the settings and press "Start the story", then "Next step".
 *   3. Stop the program with the red square in NetBeans.
 *
 * Online version: when the hosting service sets the PORT environment variable, the server
 * accepts visitors from the internet on that port and does not open a browser.
 *
 * No extra library is needed. The whole file uses only ASCII characters, so it also
 * compiles correctly when the IDE encoding is not UTF-8.
 */
public class HMACStoryWeb {

    private static final byte IPAD = 0x36; // inner padding constant
    private static final byte OPAD = 0x5C; // outer padding constant

    // Supported hash functions: {name, MessageDigest name, Mac name, block size in bytes}
    private static final String[][] HASHES = {
        {"MD5",     "MD5",     "HmacMD5",    "64"},
        {"SHA-1",   "SHA-1",   "HmacSHA1",   "64"},
        {"SHA-256", "SHA-256", "HmacSHA256", "64"},
        {"SHA-384", "SHA-384", "HmacSHA384", "128"},
        {"SHA-512", "SHA-512", "HmacSHA512", "128"}
    };

    // ------------------------------------------------------------------
    // Holds every intermediate value so the web page can display it
    // ------------------------------------------------------------------
    static class Result {
        int keyLength;          // original key length in bytes
        boolean keyWasHashed;   // true if the key was longer than the block size
        byte[] kPrime;          // key adjusted to the block size (K')
        byte[] iKeyPad;         // K' XOR ipad
        byte[] oKeyPad;         // K' XOR opad
        byte[] innerHash;       // H( (K' XOR ipad) || m )
        byte[] tag;             // final HMAC
    }

    // Helper: bytes -> hexadecimal text
    static String toHex(byte[] data) {
        StringBuilder sb = new StringBuilder();
        for (byte b : data) sb.append(String.format("%02x", b));
        return sb.toString();
    }

    // Helper: join two byte arrays (the "||" operator)
    static byte[] concat(byte[] a, byte[] b) {
        byte[] out = new byte[a.length + b.length];
        System.arraycopy(a, 0, out, 0, a.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }

    // ------------------------------------------------------------------
    // MANUAL HMAC (our own implementation of RFC 2104)
    // ------------------------------------------------------------------
    static Result hmac(String digestName, int blockSize, byte[] key, byte[] message) throws Exception {
        MessageDigest md = MessageDigest.getInstance(digestName);
        Result r = new Result();
        r.keyLength = key.length;

        // STEP 1: make the key exactly one block long (K')
        //         too long -> hash it first; too short -> pad with zero bytes
        byte[] k = key;
        if (k.length > blockSize) {
            k = md.digest(k);
            r.keyWasHashed = true;
        }
        r.kPrime = new byte[blockSize];                 // Java fills new arrays with zeros
        System.arraycopy(k, 0, r.kPrime, 0, k.length);

        // STEP 2: K' XOR ipad  and  K' XOR opad
        r.iKeyPad = new byte[blockSize];
        r.oKeyPad = new byte[blockSize];
        for (int i = 0; i < blockSize; i++) {
            r.iKeyPad[i] = (byte) (r.kPrime[i] ^ IPAD);
            r.oKeyPad[i] = (byte) (r.kPrime[i] ^ OPAD);
        }

        // STEP 3: inner hash = H( (K' XOR ipad) || message )
        md.reset();
        r.innerHash = md.digest(concat(r.iKeyPad, message));

        // STEP 4: outer hash = H( (K' XOR opad) || innerHash )  -> the HMAC tag
        md.reset();
        r.tag = md.digest(concat(r.oKeyPad, r.innerHash));
        return r;
    }

    // Java's built-in HMAC, used only to double-check our answer
    static byte[] hmacBuiltIn(String macName, byte[] key, byte[] message) throws Exception {
        Mac mac = Mac.getInstance(macName);
        mac.init(new SecretKeySpec(key, macName));
        return mac.doFinal(message);
    }

    // ------------------------------------------------------------------
    // API: /api/hmac  (called by the JavaScript on the page)
    //   input : hash, key, message (form fields)
    //   output: JSON with every intermediate value, written as hexadecimal text
    // ------------------------------------------------------------------
    static String computeJson(Map<String, String> p) {
        try {
            String hashName = p.getOrDefault("hash", "");
            String key = p.getOrDefault("key", "");
            String message = p.getOrDefault("message", "");
            if (key.isEmpty()) return "{\"ok\":false,\"error\":\"The secret key cannot be empty.\"}";
            if (key.length() > 5000 || message.length() > 5000) return "{\"ok\":false,\"error\":\"Input is too long.\"}";

            String[] hs = null;
            for (String[] x : HASHES) if (x[0].equals(hashName)) hs = x;
            if (hs == null) return "{\"ok\":false,\"error\":\"Unknown hash function.\"}";

            int blockSize = Integer.parseInt(hs[3]);
            byte[] keyBytes = key.getBytes(StandardCharsets.UTF_8);
            byte[] msgBytes = message.getBytes(StandardCharsets.UTF_8);

            Result r = hmac(hs[1], blockSize, keyBytes, msgBytes);
            byte[] lib = hmacBuiltIn(hs[2], keyBytes, msgBytes);
            boolean match = MessageDigest.isEqual(r.tag, lib);

            // Only numbers, booleans and hex text are written, so the JSON is always safe.
            return "{\"ok\":true"
                    + ",\"blockSize\":" + blockSize
                    + ",\"keyLen\":" + r.keyLength
                    + ",\"keyHashed\":" + r.keyWasHashed
                    + ",\"kPrime\":\"" + toHex(r.kPrime) + "\""
                    + ",\"iKeyPad\":\"" + toHex(r.iKeyPad) + "\""
                    + ",\"oKeyPad\":\"" + toHex(r.oKeyPad) + "\""
                    + ",\"inner\":\"" + toHex(r.innerHash) + "\""
                    + ",\"tag\":\"" + toHex(r.tag) + "\""
                    + ",\"match\":" + match + "}";
        } catch (Exception e) {
            return "{\"ok\":false,\"error\":\"Server error.\"}";
        }
    }

    // Largest request accepted, in bytes (protects the public server from huge uploads)
    private static final int MAX_BODY = 200000;

    // Helper: read the whole request body as text
    static String readBody(InputStream in) throws IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        byte[] chunk = new byte[4096];
        int n;
        while ((n = in.read(chunk)) != -1) {
            buffer.write(chunk, 0, n);
            if (buffer.size() > MAX_BODY) throw new IOException("Request is too large.");
        }
        return new String(buffer.toByteArray(), StandardCharsets.UTF_8);
    }

    // Helper: turn "a=1&b=hello+world" into a Map
    static Map<String, String> parseForm(String body) throws IOException {
        Map<String, String> map = new HashMap<String, String>();
        if (body == null || body.isEmpty()) return map;
        for (String pair : body.split("&")) {
            String[] kv = pair.split("=", 2);
            String name = URLDecoder.decode(kv[0], "UTF-8");
            String value = kv.length > 1 ? URLDecoder.decode(kv[1], "UTF-8") : "";
            map.put(name, value);
        }
        return map;
    }

    // Helper: send a response (HTML or JSON) to the browser
    static void send(HttpExchange ex, int status, String contentType, String text) throws IOException {
        byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", contentType + "; charset=UTF-8");
        if (ex.getRequestMethod().equalsIgnoreCase("HEAD")) { // health checks: headers only
            ex.sendResponseHeaders(status, -1);
            ex.close();
            return;
        }
        ex.sendResponseHeaders(status, bytes.length);
        OutputStream os = ex.getResponseBody();
        os.write(bytes);
        os.close();
    }

    // ------------------------------------------------------------------
    // MAIN: start the web server and open the browser
    // ------------------------------------------------------------------
    public static void main(String[] args) throws Exception {
        // Hosting services (e.g. Render) tell the program which port to use through PORT.
        // On our own computer PORT is not set, so the program runs in local mode.
        String hostPort = System.getenv("PORT");
        boolean online = hostPort != null && !hostPort.trim().isEmpty();

        HttpServer server = null;
        int port = 8080;
        if (online) {
            // Online: accept visitors from the internet on the given port
            port = Integer.parseInt(hostPort.trim());
            server = HttpServer.create(new InetSocketAddress("0.0.0.0", port), 0);
        } else {
            // Local: try ports 8080..8099 until one is free; bind only to this computer
            for (; port <= 8099; port++) {
                try {
                    server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), port), 0);
                    break;
                } catch (IOException busy) {
                    // port already in use -> try the next one
                }
            }
        }
        if (server == null) {
            System.out.println("Could not start the server: ports 8080-8099 are all busy.");
            return;
        }
        server.setExecutor(Executors.newFixedThreadPool(8)); // serve several visitors at once

        // The web page itself
        server.createContext("/", ex -> {
            try {
                if (!ex.getRequestURI().getPath().equals("/")) {
                    send(ex, 404, "text/html", "<h1>404 Not Found</h1>");
                    return;
                }
                send(ex, 200, "text/html", PAGE);
            } catch (Exception e) {
                send(ex, 500, "text/html", "<h1>Server error</h1>");
            }
        });

        // The HMAC calculation used by the page (POST only)
        server.createContext("/api/hmac", ex -> {
            try {
                if (!ex.getRequestMethod().equalsIgnoreCase("POST")) {
                    send(ex, 405, "application/json", "{\"ok\":false,\"error\":\"POST only.\"}");
                    return;
                }
                Map<String, String> params = parseForm(readBody(ex.getRequestBody()));
                send(ex, 200, "application/json", computeJson(params));
            } catch (Exception e) {
                send(ex, 500, "application/json", "{\"ok\":false,\"error\":\"Server error.\"}");
            }
        });
        server.start();

        if (online) {
            System.out.println("HMAC story web app is online, listening on port " + port);
            return; // the server keeps running; there is no browser to open here
        }

        String url = "http://localhost:" + port + "/";
        System.out.println("HMAC story web app is running at " + url);
        System.out.println("Stop the program (red square in NetBeans) to shut the server down.");

        // Try to open the default browser automatically
        try {
            if (Desktop.isDesktopSupported() && Desktop.getDesktop().isSupported(Desktop.Action.BROWSE)) {
                Desktop.getDesktop().browse(new URI(url));
            }
        } catch (Exception e) {
            System.out.println("Please open " + url + " in your browser.");
        }
    }

    // ==================================================================
    // THE WEB PAGE (HTML + CSS + JavaScript), stored as lines of text.
    // You do not need to change this part to understand the HMAC code above.
    // ==================================================================
    private static final String PAGE = String.join("\n",
        "<!DOCTYPE html>",
        "<html lang='en'>",
        "<head>",
        "<meta charset='UTF-8'>",
        "<meta name='viewport' content='width=device-width, initial-scale=1'>",
        "<title>HMAC Story: Alice, Bob and Mallory</title>",
        "<style>",
        ":root{--navy:#1f3a5f;--teal:#0e8a8a;--amber:#e8a33d;--red:#c0392b;--green:#1e8449;--bg:#eef3f8}",
        "*{box-sizing:border-box}",
        "body{margin:0;font-family:Segoe UI,Arial,sans-serif;background:var(--bg);color:#1a1f2b}",
        "header{background:linear-gradient(135deg,#1f3a5f,#0e8a8a);color:#fff;padding:24px 16px;text-align:center}",
        "header h1{margin:0 0 6px;font-size:32px}",
        "header p{margin:0;opacity:.92;font-size:17px}",
        ".wrap{max-width:1020px;margin:0 auto;padding:12px 16px 40px}",
        ".card{background:#fff;border-radius:12px;padding:16px 18px;margin:14px 0;box-shadow:0 2px 8px rgba(0,0,0,.12)}",
        ".card h2{margin:0 0 10px;font-size:19px;color:var(--navy)}",
        ".grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:14px}",
        "label{display:block;font-weight:600;font-size:14px;margin-bottom:4px}",
        "input[type=text],select{width:100%;padding:9px;font-size:15px;border:1px solid #b8c4d0;border-radius:6px}",
        "input:disabled,select:disabled{background:#eef1f4}",
        ".radios label{font-weight:500;display:flex;gap:8px;align-items:flex-start;margin:6px 0;cursor:pointer}",
        ".radios input{margin-top:4px}",
        ".btns{display:flex;flex-wrap:wrap;gap:10px;margin-top:16px;align-items:center}",
        "button{border:0;border-radius:8px;padding:12px 22px;font-size:17px;cursor:pointer;color:#fff;background:var(--teal)}",
        "button:hover{filter:brightness(.92)}",
        "button.sec{background:#5d6d7e}",
        "button.on{background:var(--amber);color:#1a1f2b}",
        "button:disabled{opacity:.45;cursor:not-allowed}",
        ".err{color:var(--red);font-weight:600;margin-top:8px;min-height:20px}",
        ".dots{display:flex;gap:6px;margin:0 0 14px}",
        ".dot{flex:1;height:8px;border-radius:4px;background:#d5dde5;transition:background .4s}",
        ".dot.on{background:var(--teal)}",
        ".dot.cur{background:var(--amber)}",
        ".scene{display:flex;align-items:flex-start;justify-content:space-between;gap:6px}",
        ".actor{width:150px;text-align:center}",
        ".face{font-size:64px;line-height:1.1}",
        ".actor b{display:block;font-size:19px;color:var(--navy)}",
        ".keybox{margin-top:6px;font-size:13px;border-radius:14px;padding:4px 9px;display:inline-block;background:#fdebd0;border:1px solid var(--amber);visibility:hidden;max-width:100%;word-break:break-all}",
        ".keybox.show{visibility:visible}",
        ".keybox.none{background:#f2f3f4;border-color:#bbb;color:#777}",
        ".bubble{margin-top:8px;min-height:40px;font-size:14px;background:#eaf2f8;border:1px solid #b8d4ea;border-radius:10px;padding:7px 9px;visibility:hidden;word-break:break-word}",
        ".bubble.show{visibility:visible}",
        ".channel{flex:1;position:relative;height:200px}",
        ".wire{position:absolute;left:0;right:0;top:128px;height:6px;border-radius:3px;background:repeating-linear-gradient(90deg,#9fb3c8 0 14px,transparent 14px 22px)}",
        ".mal{position:absolute;left:50%;top:0;transform:translateX(-50%);text-align:center;width:150px}",
        ".mal .face{font-size:46px}",
        ".mal small{display:block;color:var(--red);font-weight:700;font-size:13px}",
        ".env{position:absolute;top:104px;left:0;font-size:36px;transition:left 1.4s ease;visibility:hidden}",
        ".env.show{visibility:visible}",
        ".env.p0{left:0}",
        ".env.p1{left:calc(50% - 18px)}",
        ".env.p2{left:calc(100% - 40px)}",
        ".envinfo{position:absolute;left:0;right:0;bottom:0;text-align:center;font-size:13px;color:#333;word-break:break-word}",
        ".narr{background:#fff8e7;border-left:6px solid var(--amber);padding:12px 16px;border-radius:8px;margin-top:12px}",
        ".narr h3{margin:0 0 4px;font-size:20px;color:var(--navy)}",
        ".narr p{margin:0;font-size:16px;line-height:1.5}",
        ".mini{border-left:6px solid var(--teal);background:#f7fafc;border-radius:8px;padding:10px 12px;margin:10px 0;animation:pop .5s}",
        "@keyframes pop{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:none}}",
        ".mini h3{margin:0 0 3px;font-size:16px;color:var(--navy)}",
        ".mini p{margin:0 0 6px;color:#444;font-size:14px;line-height:1.45}",
        ".hex{font-family:Consolas,monospace;font-size:12.5px;background:#1a1f2b;color:#e8f6f3;padding:7px 9px;border-radius:6px;word-break:break-all;cursor:pointer;margin:3px 0 6px}",
        ".hex.tag{background:var(--teal);color:#fff;font-weight:700}",
        ".diff{background:var(--red);color:#fff;border-radius:2px}",
        ".cmp{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:12px}",
        ".verdict{border-radius:10px;padding:14px;font-size:20px;font-weight:700;text-align:center;margin-top:12px}",
        ".verdict.ok{background:#d5f5e3;border:2px solid var(--green);color:#145a32}",
        ".verdict.bad{background:#fadbd8;border:2px solid var(--red);color:#922b21}",
        ".formula{background:#1f3a5f;color:#fff;border-radius:10px;padding:10px;text-align:center;font-family:Cambria,serif;font-size:17px;margin-bottom:6px}",
        ".note{font-size:13px;color:#555;display:block}",
        "details{margin:8px 0}",
        "summary{cursor:pointer;font-weight:600;color:var(--teal)}",
        "footer{text-align:center;color:#555;font-size:13px;margin-top:20px}",
        "@media(max-width:720px){.actor{width:92px}.face{font-size:42px}.mal{width:110px}.actor b{font-size:16px}}",
        "</style>",
        "</head>",
        "<body>",
        "<header>",
        "<h1>&#128272; How HMAC Works</h1>",
        "<p>Alice sends a message to Bob. Can Bob trust it? Follow the story, step by step.</p>",
        "</header>",
        "<div class='wrap'>",
        "",
        "<div class='card'>",
        "<h2>1. Set up the story</h2>",
        "<div class='grid'>",
        "<div><label for='hash'>Hash function used by HMAC</label>",
        "<select id='hash'><option>MD5</option><option>SHA-1</option><option selected>SHA-256</option><option>SHA-384</option><option>SHA-512</option></select></div>",
        "<div><label for='key'>Secret key (only Alice and Bob know it)</label><input type='text' id='key' value='secret'></div>",
        "<div><label for='msg'>Alice's message</label><input type='text' id='msg' value='Pay Ali RM100'></div>",
        "</div>",
        "<div class='radios' style='margin-top:12px'>",
        "<label>What does Mallory do?</label>",
        "<label><input type='radio' name='sc' value='1'> <span>Nothing: she just watches (normal, safe delivery)</span></label>",
        "<label><input type='radio' name='sc' value='2' checked> <span>She changes the message but keeps Alice's tag</span></label>",
        "<label><input type='radio' name='sc' value='3'> <span>She changes the message and makes her own tag (she does not know the key)</span></label>",
        "</div>",
        "<div class='grid' style='margin-top:6px'>",
        "<div id='tbox'><label for='tmsg'>Mallory's fake message</label><input type='text' id='tmsg' value='Pay Mallory RM9000'></div>",
        "<div id='gbox' style='display:none'><label for='gkey'>Mallory's guess of the key</label><input type='text' id='gkey' value='password123'></div>",
        "</div>",
        "<div class='btns'>",
        "<button id='next'>Start the story</button>",
        "<button id='auto' class='sec'>Auto-play: off</button>",
        "<button id='reset' class='sec'>Reset</button>",
        "</div>",
        "<div class='err' id='err'></div>",
        "</div>",
        "",
        "<div class='card'>",
        "<div class='dots'><div class='dot'></div><div class='dot'></div><div class='dot'></div><div class='dot'></div><div class='dot'></div><div class='dot'></div><div class='dot'></div></div>",
        "<div class='scene'>",
        "<div class='actor'><div class='face'>&#128105;</div><b>Alice</b><div id='aKey' class='keybox'></div><div id='aBub' class='bubble'></div></div>",
        "<div class='channel'>",
        "<div class='mal'><div class='face' id='mFace'>&#128520;</div><small id='mLab'>Mallory (attacker)</small><div id='mKey' class='keybox'></div></div>",
        "<div class='wire'></div>",
        "<div id='env' class='env'>&#9993;</div>",
        "<div id='envInfo' class='envinfo'></div>",
        "</div>",
        "<div class='actor'><div class='face'>&#128104;</div><b>Bob</b><div id='bKey' class='keybox'></div><div id='bBub' class='bubble'></div></div>",
        "</div>",
        "<div class='narr'><h3 id='ntitle'></h3><p id='ntext'></p></div>",
        "</div>",
        "",
        "<div class='card'>",
        "<h2>What is happening inside</h2>",
        "<div id='board'></div>",
        "</div>",
        "",
        "<footer>CSF3233 Cybersecurity &ndash; HMAC (RFC 2104). Every HMAC value on this page is calculated by our Java program.</footer>",
        "</div>",
        "",
        "<script>",
        "(function(){",
        "var E={key:String.fromCodePoint(0x1F511),ok:String.fromCodePoint(0x2705),no:String.fromCodePoint(0x274C),pen:String.fromCodePoint(0x270F),eyes:String.fromCodePoint(0x1F440),qm:String.fromCodePoint(0x2753),devil:String.fromCodePoint(0x1F608)};",
        "var OPLUS=String.fromCharCode(0x2295),LQ=String.fromCharCode(0x201C),RQ=String.fromCharCode(0x201D);",
        "function q(s){return LQ+s+RQ;}",
        "function $(id){return document.getElementById(id);}",
        "function sleep(ms){return new Promise(function(r){setTimeout(r,ms);});}",
        "function el(tag,cls,text){var e=document.createElement(tag);if(cls){e.className=cls;}if(text!==undefined){e.textContent=text;}return e;}",
        "var st={step:0,d:null,busy:false,auto:false};",
        "",
        "function hexBox(hex,cls){",
        "  var d=el('div','hex '+(cls||''));var full=false;",
        "  function paint(){d.textContent=(full||hex.length<=80)?hex:hex.slice(0,56)+' ... '+hex.slice(-16);}",
        "  paint();",
        "  if(hex.length>80){d.title='Click to show all / less';d.onclick=function(){full=!full;paint();};}",
        "  return d;",
        "}",
        "function mini(title,text){var c=el('div','mini');c.appendChild(el('h3','',title));if(text){c.appendChild(el('p','',text));}return c;}",
        "function narrate(t,x){$('ntitle').textContent=t;$('ntext').textContent=x;}",
        "function setDots(n){var ds=document.querySelectorAll('.dot');for(var i=0;i<ds.length;i++){ds[i].className='dot'+(i<n?' on':'')+(i===n-1?' cur':'');}}",
        "function keyTag(id,text,has){var e=$(id);e.textContent=text;e.className='keybox show'+(has?'':' none');}",
        "function formulaCard(){var f=el('div','formula','HMAC(K, m) = H( (K\\' '+OPLUS+' opad) || H( (K\\' '+OPLUS+' ipad) || m ) )');return f;}",
        "",
        "function machineCards(r,who){",
        "  var out=[];",
        "  var c1=mini(`1. Prepare the key (K')`, r.keyHashed",
        "    ? `The key is ${r.keyLen} bytes, longer than the hash block (${r.blockSize} bytes), so ${who} hashes it first and then pads it with zeros.`",
        "    : `The key is ${r.keyLen} bytes. The hash works on ${r.blockSize}-byte blocks, so ${who} adds ${r.blockSize-r.keyLen} zero bytes.`);",
        "  c1.appendChild(hexBox(r.kPrime));out.push(c1);",
        "  var c2=mini(`2. Make two secret versions of the key`,`K' ${OPLUS} ipad (0x36) is used for the inner hash. K' ${OPLUS} opad (0x5C) is used for the outer hash.`);",
        "  c2.appendChild(el('small','note','inner key pad'));c2.appendChild(hexBox(r.iKeyPad));",
        "  c2.appendChild(el('small','note','outer key pad'));c2.appendChild(hexBox(r.oKeyPad));out.push(c2);",
        "  var c3=mini(`3. Inner hash`,`Hash( inner key pad + the message ). The message goes in here.`);",
        "  c3.appendChild(hexBox(r.inner));out.push(c3);",
        "  var c4=mini(`4. Outer hash = the HMAC tag`,`Hash( outer key pad + inner hash ). This short fingerprint is the tag.`);",
        "  c4.appendChild(hexBox(r.tag,'tag'));",
        "  c4.appendChild(el('span','note',r.match?E.ok+' Double-checked with Java built-in HMAC: same result.':E.no+' Different from the Java built-in HMAC!'));",
        "  out.push(c4);",
        "  return out;",
        "}",
        "async function revealAll(parent,cards,gap){for(var i=0;i<cards.length;i++){parent.appendChild(cards[i]);await sleep(gap);}}",
        "",
        "async function api(hash,key,msg){",
        "  var body=new URLSearchParams({hash:hash,key:key,message:msg});",
        "  var r=await fetch('/api/hmac',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:body.toString()});",
        "  var j=await r.json();",
        "  if(!j.ok){throw new Error(j.error);}",
        "  return j;",
        "}",
        "function diffBox(a,b){",
        "  var d=el('div','hex tag');",
        "  for(var i=0;i<a.length;i++){",
        "    if(a.charAt(i)!==b.charAt(i)){var s=el('span','diff',a.charAt(i));d.appendChild(s);}",
        "    else{d.appendChild(document.createTextNode(a.charAt(i)));}",
        "  }",
        "  return d;",
        "}",
        "function bitsDiff(a,b){",
        "  var n=0;",
        "  for(var i=0;i<Math.min(a.length,b.length);i++){",
        "    var x=parseInt(a.charAt(i),16)^parseInt(b.charAt(i),16);",
        "    while(x){n+=x&1;x>>=1;}",
        "  }",
        "  return n;",
        "}",
        "function readInputs(){",
        "  return {hash:$('hash').value,key:$('key').value,msg:$('msg').value,",
        "    sc:document.querySelector('input[name=sc]:checked').value,tmsg:$('tmsg').value,gkey:$('gkey').value};",
        "}",
        "function lockInputs(lock){",
        "  var ids=['hash','key','msg','tmsg','gkey'];",
        "  for(var i=0;i<ids.length;i++){$(ids[i]).disabled=lock;}",
        "  var rs=document.getElementsByName('sc');for(var j=0;j<rs.length;j++){rs[j].disabled=lock;}",
        "}",
        "function showErr(t){$('err').textContent=t;}",
        "",
        "async function begin(){",
        "  showErr('');",
        "  var v=readInputs();",
        "  if(!v.key){showErr('Please type a secret key (it cannot be empty).');return false;}",
        "  if(!v.msg){showErr('Please type a message for Alice.');return false;}",
        "  var recMsg=v.msg;",
        "  if(v.sc!=='1'){recMsg=v.tmsg?v.tmsg:v.msg+'!';}",
        "  var gk=v.gkey?v.gkey:'guess';",
        "  try{",
        "    var aliceRes=await api(v.hash,v.key,v.msg);",
        "    var malRes=null;",
        "    if(v.sc==='3'){malRes=await api(v.hash,gk,recMsg);}",
        "    var bobRes=await api(v.hash,v.key,recMsg);",
        "    st.d={v:v,recMsg:recMsg,gk:gk,aliceRes:aliceRes,malRes:malRes,bobRes:bobRes,recTag:(v.sc==='3'?malRes.tag:aliceRes.tag)};",
        "  }catch(e){showErr('Error: '+e.message);return false;}",
        "  lockInputs(true);",
        "  return true;",
        "}",
        "",
        "async function show(n){",
        "  st.busy=true;$('next').disabled=true;setDots(n);",
        "  var d=st.d,v=d.v,B=$('board');",
        "  if(n===1){",
        "    narrate('Step 1: Alice and Bob share a secret key','Before they talk, Alice and Bob secretly agree on a key. Mallory can listen to everything on the wire, but she does not know the key.');",
        "    keyTag('aKey',E.key+' '+v.key,true);keyTag('bKey',E.key+' '+v.key,true);keyTag('mKey',E.qm+' no key',false);",
        "    B.innerHTML='';B.appendChild(formulaCard());",
        "    B.appendChild(mini('The shared secret','HMAC is symmetric: the same secret key is used to make the tag (Alice) and to check the tag (Bob).'));",
        "  }else if(n===2){",
        "    narrate('Step 2: Alice writes a message','Alice wants to send '+q(v.msg)+' to Bob. But how can Bob be sure it really came from Alice, and that nobody changed it on the way? Alice will attach a tag made with HMAC.');",
        "    $('aBub').textContent=q(v.msg);$('aBub').className='bubble show';",
        "  }else if(n===3){",
        "    narrate('Step 3: Alice makes the HMAC tag','Alice puts her secret key and the message into the HMAC machine. It hashes twice and gives a short fingerprint called the tag.');",
        "    B.innerHTML='';B.appendChild(formulaCard());",
        "    await revealAll(B,machineCards(d.aliceRes,'Alice'),1100);",
        "  }else if(n===4){",
        "    narrate('Step 4: Alice sends message + tag','Alice puts the message and the tag in an envelope and sends it over the open network. The secret key is NOT in the envelope.');",
        "    $('envInfo').textContent='Envelope: '+q(v.msg)+' + tag '+d.aliceRes.tag.slice(0,16)+'...';",
        "    $('env').className='env show p0';await sleep(80);$('env').className='env show p1';",
        "    B.innerHTML='';B.appendChild(mini('Inside the envelope','1) the message   2) the tag. Anyone who grabs the envelope can read both, because HMAC does not hide the message.'));",
        "    B.appendChild(hexBox(d.aliceRes.tag,'tag'));",
        "    await sleep(1500);",
        "  }else if(n===5){",
        "    B.innerHTML='';",
        "    if(v.sc==='1'){",
        "      $('mLab').textContent=E.eyes+' only watching';",
        "      narrate('Step 5: Mallory only watches','Mallory can read the message (HMAC does not hide it), but this time she changes nothing. Next time, try letting Mallory attack!');",
        "      B.appendChild(mini('Nothing changed','The envelope reaches Bob exactly as Alice sent it.'));",
        "    }else if(v.sc==='2'){",
        "      $('mFace').textContent=E.pen;$('mLab').textContent='editing the message!';",
        "      narrate('Step 5: Mallory changes the message!','Mallory opens the envelope and changes the message to '+q(d.recMsg)+'. She keeps Alice\\'s old tag and hopes Bob will not notice.');",
        "      $('envInfo').textContent='Envelope: '+q(d.recMsg)+' + OLD tag '+d.aliceRes.tag.slice(0,16)+'...';",
        "      var m2=mini('Mallory cannot fix the tag','To make a matching tag she would need the secret key. She does not have it, so she leaves Alice\\'s old tag in the envelope.');",
        "      m2.appendChild(hexBox(d.aliceRes.tag,'tag'));B.appendChild(m2);",
        "    }else{",
        "      $('mFace').textContent=E.pen;$('mLab').textContent='forging a tag!';",
        "      narrate('Step 5: Mallory changes the message and makes her own tag','Mallory changes the message to '+q(d.recMsg)+'. She does not know the secret key, so she guesses '+q(d.gk)+' and makes her own tag.');",
        "      $('envInfo').textContent='Envelope: '+q(d.recMsg)+' + Mallory\\'s tag '+d.malRes.tag.slice(0,16)+'...';",
        "      var m3=mini('Mallory\\'s forged tag (made with her guessed key)','');",
        "      m3.appendChild(hexBox(d.malRes.tag,'tag'));",
        "      m3.appendChild(el('small','note','Alice\\'s real tag for the original message (for comparison)'));",
        "      m3.appendChild(hexBox(d.aliceRes.tag));",
        "      B.appendChild(m3);",
        "    }",
        "    await sleep(1200);",
        "  }else if(n===6){",
        "    $('env').className='env show p2';",
        "    narrate('Step 6: Bob checks the message','Bob receives the envelope. He has the same secret key, so he runs the same HMAC machine on the message he received and gets his own tag.');",
        "    await sleep(1500);",
        "    $('bBub').textContent=q(d.recMsg);$('bBub').className='bubble show';",
        "    B.innerHTML='';B.appendChild(formulaCard());",
        "    B.appendChild(mini('Bob runs the same machine','Bob uses the message he received: '+q(d.recMsg)+' and his own copy of the secret key.'));",
        "    var dt=el('details');dt.appendChild(el('summary','',`Show the steps inside Bob's HMAC machine`));",
        "    var cs=machineCards(d.bobRes,'Bob');for(var i=0;i<cs.length;i++){dt.appendChild(cs[i]);}",
        "    B.appendChild(dt);",
        "    var bt=mini(`Bob's tag`,'');bt.appendChild(hexBox(d.bobRes.tag,'tag'));B.appendChild(bt);",
        "  }else if(n===7){",
        "    var a=d.recTag,b=d.bobRes.tag,same=(a===b);",
        "    narrate('Step 7: Bob compares the two tags',same?'The tag in the envelope and the tag Bob calculated are exactly the same.':'The tag in the envelope and the tag Bob calculated are different. Red letters show where they differ.');",
        "    B.innerHTML='';",
        "    var g=el('div','cmp');",
        "    var l=mini('Tag that came in the envelope','');l.appendChild(diffBox(a,b));",
        "    var r=mini('Tag Bob calculated with his key','');r.appendChild(diffBox(b,a));",
        "    g.appendChild(l);g.appendChild(r);B.appendChild(g);",
        "    B.appendChild(el('div','verdict '+(same?'ok':'bad'),same?E.ok+' VALID: the message is authentic and unchanged. Bob accepts it.':E.no+' INVALID: Bob rejects the message!'));",
        "    var bits=bitsDiff(a,b);",
        "    var lesson;",
        "    if(v.sc==='1'){lesson='Nothing was changed, so the tags match. Bob can trust that the message came from someone who knows the key (Alice).';}",
        "    else if(v.sc==='2'){lesson='Mallory changed the message but could not fix the tag because she does not have the key. Even a tiny change makes a completely different tag (about half of the bits flip: the avalanche effect).';}",
        "    else if(same){lesson='Mallory guessed the key correctly, so she could forge a valid tag! This is why the key must be long, random and secret.';}",
        "    else{lesson='Mallory made her own tag, but without the real key it does not match. Only someone who knows the key can make a valid tag.';}",
        "    var m=mini('What did we learn?',lesson+' The two tags differ in '+bits+' of '+(a.length*4)+' bits.');",
        "    B.appendChild(m);",
        "    B.appendChild(mini('Remember','HMAC proves WHO sent the message and that it was NOT changed. It does not hide the message. To keep the message secret you must also encrypt it.'));",
        "  }",
        "  st.busy=false;$('next').disabled=false;",
        "  if(n===7){$('next').textContent='Play again';st.auto=false;$('auto').textContent='Auto-play: off';$('auto').className='sec';}",
        "  else if(st.auto){setTimeout(onNext,1800);}",
        "}",
        "",
        "async function onNext(){",
        "  if(st.busy){return;}",
        "  if(st.step===0){",
        "    var ok=await begin();if(!ok){return;}",
        "    st.step=1;$('next').textContent='Next step';await show(1);return;",
        "  }",
        "  if(st.step===7){resetAll();return;}",
        "  st.step++;await show(st.step);",
        "}",
        "",
        "function resetAll(){",
        "  st.step=0;st.d=null;st.busy=false;",
        "  lockInputs(false);showErr('');",
        "  $('next').textContent='Start the story';$('next').disabled=false;",
        "  ['aKey','bKey','mKey'].forEach(function(i){$(i).className='keybox';$(i).textContent='';});",
        "  ['aBub','bBub'].forEach(function(i){$(i).className='bubble';$(i).textContent='';});",
        "  $('env').className='env';$('envInfo').textContent='';",
        "  $('mFace').textContent=E.devil;$('mLab').textContent='Mallory (attacker)';",
        "  $('board').innerHTML='';setDots(0);",
        "  narrate('Meet the characters','Alice wants to send a message to Bob. Mallory is listening on the network and may try to cheat. Choose the settings above, then press Start the story.');",
        "}",
        "function updateScenario(){",
        "  var sc=document.querySelector('input[name=sc]:checked').value;",
        "  $('tbox').style.display=(sc==='1')?'none':'block';",
        "  $('gbox').style.display=(sc==='3')?'block':'none';",
        "}",
        "$('next').onclick=onNext;",
        "$('reset').onclick=resetAll;",
        "$('auto').onclick=function(){",
        "  st.auto=!st.auto;",
        "  $('auto').textContent='Auto-play: '+(st.auto?'on':'off');",
        "  $('auto').className=st.auto?'on':'sec';",
        "  if(st.auto&&st.step>0&&st.step<7&&!st.busy){setTimeout(onNext,500);}",
        "};",
        "var rs=document.getElementsByName('sc');for(var i=0;i<rs.length;i++){rs[i].onchange=updateScenario;}",
        "updateScenario();resetAll();",
        "})();",
        "</script>",
        "</body>",
        "</html>",
        ""
    );
}
