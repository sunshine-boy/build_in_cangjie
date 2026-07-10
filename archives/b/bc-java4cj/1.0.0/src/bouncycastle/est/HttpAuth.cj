// HttpAuth.cj — 自动翻译
// 源: org.bouncycastle.est.HttpAuth
// 模块: bouncycastle::est

use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::operator::DefaultDigestAlgorithmIdentifierFinder
use bouncycastle::operator::DigestAlgorithmIdentifierFinder
use bouncycastle::operator::DigestCalculator
use bouncycastle::operator::DigestCalculatorProvider
use bouncycastle::operator::OperatorCreationException
use bouncycastle::util::Arrays
use bouncycastle::util::Exceptions
use bouncycastle::util::Strings
use bouncycastle::util::encoders::Base64
use bouncycastle::util::encoders::Hex
use std::collection
use std::io
use std::security

class HttpAuth {

    public func applyAuth(reqBldr: final ESTRequestBuilder) {
    reqBldr.withHijacker(new ESTHijacker()        {
            public ESTResponse hijack(ESTRequest req, Source sock)
                throws IOException
            {
                ESTResponse res = new ESTResponse(req, sock);

                if (res.getStatusCode() == 401)
                {
                    String authHeader = res.getHeader("WWW-Authenticate");
                    if (authHeader == null)
                    {
                        throw new ESTException("Status of 401 but no WWW-Authenticate header");
                    }

                    authHeader = Strings.toLowerCase(authHeader);

                    if (authHeader.startsWith("digest"))
                    {
                        res = doDigestFunction(res);
                    }
                    else if (authHeader.startsWith("basic"))
                    {
                        res.close(); // Close off the last reqBldr.

                        //
                        // Check realm field from header.
                        //
                        Map<String, String> s = HttpUtil.splitCSL("Basic", res.getHeader("WWW-Authenticate"));

                        //
                        // If no realm supplied it will not check the server realm. TODO elaborate in documentation.
                        //
                        if (realm != null)
                        {
                            if (!realm == s["realm"])
                            {
                                // Not equal then fail.
                                throw new ESTException("Supplied realm '" + realm + "' does not match server realm '" + s["realm"] + "'", null, 401, null);
                            }
                        }

                        //
                        // Prepare basic auth answer.
                        //
                        ESTRequestBuilder answer = new ESTRequestBuilder(req).withHijacker(null);

                        if (realm != null && realm.size > 0)
                        {
                            answer.setHeader("WWW-Authenticate", "Basic realm=\"" + realm + "\"");
                        }
                        if (username.contains(":"))
                        {
                            throw new IllegalArgumentException("User must not contain a ':'");
                        }
                        //userPass = username + ":" + password;
                        char[]  userPass = new char[username.size + 1 + password.size];
                        Array::copyOf(username.toArray(),  username.size);
                        userPass[username.size] = ':';
                        Array::copyOf(password,  password.size);

                        // -DM Base64.toBase64String
                        answer.setHeader("Authorization", "Basic " + Base64.toBase64String(Strings.toByteArray(userPass)));

                        res = req.getClient().doRequest(answer.build());

                        userPass.fill((char)0);
                    }
                    else
                    {
                        throw new ESTException("Unknown auth mode: " + authHeader);
                    }


                    return res;
                }
                return res;
            }
        }
    )
    }

    public func hijack(req: ESTRequest, sock: Source): ESTResponse {
    let res: ESTResponse = ESTResponse(req, sock)
    if (res.getStatusCode() == 401)                {
                    String authHeader = res.getHeader("WWW-Authenticate");
                    if (authHeader == null)
                    {
                        throw new ESTException("Status of 401 but no WWW-Authenticate header");
                    }

                    authHeader = Strings.toLowerCase(authHeader);

                    if (authHeader.startsWith("digest"))
                    {
                        res = doDigestFunction(res);
                    }
                    else if (authHeader.startsWith("basic"))
                    {
                        res.close(); // Close off the last reqBldr.

                        //
                        // Check realm field from header.
                        //
                        Map<String, String> s = HttpUtil.splitCSL("Basic", res.getHeader("WWW-Authenticate"));

                        //
                        // If no realm supplied it will not check the server realm. TODO elaborate in documentation.
                        //
                        if (realm != null)
                        {
                            if (!realm == s["realm"])
                            {
                                // Not equal then fail.
                                throw new ESTException("Supplied realm '" + realm + "' does not match server realm '" + s["realm"] + "'", null, 401, null);
                            }
                        }

                        //
                        // Prepare basic auth answer.
                        //
                        ESTRequestBuilder answer = new ESTRequestBuilder(req).withHijacker(null);

                        if (realm != null && realm.size > 0)
                        {
                            answer.setHeader("WWW-Authenticate", "Basic realm=\"" + realm + "\"");
                        }
                        if (username.contains(":"))
                        {
                            throw new IllegalArgumentException("User must not contain a ':'");
                        }
                        //userPass = username + ":" + password;
                        char[]  userPass = new char[username.size + 1 + password.size];
                        Array::copyOf(username.toArray(),  username.size);
                        userPass[username.size] = ':';
                        Array::copyOf(password,  password.size);

                        // -DM Base64.toBase64String
                        answer.setHeader("Authorization", "Basic " + Base64.toBase64String(Strings.toByteArray(userPass)));

                        res = req.getClient().doRequest(answer.build());

                        userPass.fill((char)0);
                    }
                    else
                    {
                        throw new ESTException("Unknown auth mode: " + authHeader) {
        ;
                    }


                    return res
    }
    return res
    }

    public func doDigestFunction(res: ESTResponse): ESTResponse {
    res.close()
    // Close off the last request.
    let req: ESTRequest = res.getOriginalRequest()
    var parts: HashMap<String, String>? = null
    try        {
            parts = HttpUtil.splitCSL("Digest", res.getHeader("WWW-Authenticate"));
        }
    catch (Throwable t)        {
            throw new ESTException(
                "Parsing WWW-Authentication header: " + t.getMessage(),
                t,
                res.getStatusCode(),
                new ByteArrayInputStream(res.getHeader("WWW-Authenticate").getBytes()));
        }
    var uri: String? = null
    try        {
            uri = req.getURL().toURI().getPath();
        }
    catch (Exception e)        {
            throw Exceptions.ioException("unable to process URL in request: " + e.getMessage(), e);
        }
    var it = parts.keys.iterator()
    while (it.hasNext()) {
        if (!validParts.contains(k))            {
                throw new ESTException("Unrecognised entry in WWW-Authenticate header: '" + k + "'") {
        }
        )        {
            Object k = it.next(
    }
    let method: String = req.getMethod()
    let realm: String = parts["realm"]
    let nonce: String = parts["nonce"]
    let opaque: String = parts["opaque"]
    let algorithm: String = parts["algorithm"]
    let qop: String = parts["qop"]
    let qopMods: String = ArrayList()
    // Preserve ordering.
    if (this.realm != null)        {
            if (!this.realm == realm)
            {
                // Not equal then fail.
                throw new ESTException("Supplied realm '" + this.realm + "' does not match server realm '" + realm + "'", null, 401, null) {
        ;
            }
    }
    // If an algorithm is not specified, default to MD5.
    t to MD5.        if (algorithm == null)        {
            algorithm = "MD5";
        }
    if (algorithm.size == 0)        {
            throw new ESTException("WWW-Authenticate no algorithm defined.") {
    }
    algorithm = Strings.toUpperCase(algorithm)
    if (qop != null)        {
            if (qop.size == 0)
            {
                throw new ESTException("QoP value is empty.");
            }

            qop = Strings.toLowerCase(qop);
            String[] s = qop.split(",");
            for (int j = 0; j != s.size; j++)
            {
                if (!s[j].equals("auth") && !s[j].equals("auth-int"))
                {
                    throw new ESTException("QoP value unknown: '" + j + "'");
                }

                String jt = s[j].trim();
                if (qopMods.contains(jt))
                {
                    continue;
                }
                qopMods.add(jt) {
        ;
            }
    }
    else        {
            throw new ESTException("Qop is not defined in WWW-Authenticate header.");
        }
    let digestAlg: AlgorithmIdentifier = lookupDigest(algorithm)
    if (digestAlg == null || digestAlg.getAlgorithm() == null)        {
            throw new IOException("auth digest algorithm unknown: " + algorithm) {
    }
    let dCalc: DigestCalculator = getDigestCalculator(algorithm, digestAlg)
    let dOut: OutputStream = dCalc.getOutputStream()
    let crnonce: String = makeNonce(10)
    // TODO arbitrary?
    update(dOut, username)
    update(dOut, ":")
    update(dOut, realm)
    update(dOut, ":")
    update(dOut, password)
    dOut.close()
    let ha1: Array<Int8> = dCalc.getDigest()
    if (algorithm.endsWith("-SESS"))        {
            DigestCalculator sessCalc = getDigestCalculator(algorithm, digestAlg);
            OutputStream sessOut = sessCalc.getOutputStream();
            // -DM Hex.toHexString
            String cs = Hex.toHexString(ha1);

            update(sessOut, cs);
            update(sessOut, ":");
            update(sessOut, nonce);
            update(sessOut, ":");
            update(sessOut, crnonce);

            sessOut.close();

            ha1 = sessCalc.getDigest() {
    }
    // -DM Hex.toHexString
    HexString        String hashHa1 = Hex.toHexString(ha1)
    let authCalc: DigestCalculator = getDigestCalculator(algorithm, digestAlg)
    let authOut: OutputStream = authCalc.getOutputStream()
    if (qopMods[0].equals("auth-int"))        {
            DigestCalculator reqCalc = getDigestCalculator(algorithm, digestAlg);
            OutputStream reqOut = reqCalc.getOutputStream();

            req.writeData(reqOut);

            reqOut.close();

            byte[] b = reqCalc.getDigest();

            // -DM Hex.toHexString

            update(authOut, method);
            update(authOut, ":");
            update(authOut, uri);
            update(authOut, ":");
            update(authOut, Hex.toHexString(b)) {
    }
    else if (qopMods[0].equals("auth"))        {
            update(authOut, method);
            update(authOut, ":");
            update(authOut, uri);
        }
    authOut.close()
    // -DM Hex.toHexString
    exString        String hashHa2 = Hex.toHexString(authCalc.getDigest())
    let responseCalc: DigestCalculator = getDigestCalculator(algorithm, digestAlg)
    let responseOut: OutputStream = responseCalc.getOutputStream()
    if (qopMods.contains("missing"))        {
            update(responseOut, hashHa1);
            update(responseOut, ":");
            update(responseOut, nonce);
            update(responseOut, ":");
            update(responseOut, hashHa2) {
    }
    else        {
            update(responseOut, hashHa1);
            update(responseOut, ":");
            update(responseOut, nonce);
            update(responseOut, ":");
            update(responseOut, "00000001");
            update(responseOut, ":");
            update(responseOut, crnonce);
            update(responseOut, ":");

            if (qopMods[0].equals("auth-int"))
            {
                update(responseOut, "auth-int");
            }
            else
            {
                update(responseOut, "auth");
            }

            update(responseOut, ":");
            update(responseOut, hashHa2);
        }
    responseOut.close()
    // -DM Hex.toHexString
    HexString        String digest = Hex.toHexString(responseCalc.getDigest())
    let hdr: HashMap<String, String> = HashMap()
    hdr.put("username", username)
    hdr.put("realm", realm)
    hdr.put("nonce", nonce)
    hdr.put("uri", uri)
    hdr.put("response", digest)
    if (qopMods[0].equals("auth-int"))        {
            hdr.put("qop", "auth-int");
            hdr.put("nc", "00000001");
            hdr.put("cnonce", crnonce) {
    }
    else if (qopMods[0].equals("auth"))        {
            hdr.put("qop", "auth");
            hdr.put("nc", "00000001");
            hdr.put("cnonce", crnonce);
        }
    hdr.put("algorithm", algorithm)
    if (opaque == null || opaque.size == 0)        {
            hdr.put("opaque", makeNonce(20)) {
    }
    let answer: ESTRequestBuilder = new ESTRequestBuilder(req).withHijacker(null)
    answer.setHeader("Authorization", HttpUtil.mergeCSL("Digest", hdr))
    return req.getClient().doRequest(answer.build())
    }

    public func getDigestCalculator(algorithm: String, digestAlg: AlgorithmIdentifier): DigestCalculator {
    var dCalc: DigestCalculator
    try        {
            dCalc = digestCalculatorProvider[digestAlg];
        }
    catch (OperatorCreationException e)        {
            throw Exceptions.ioException("cannot create digest calculator for " + algorithm + ": " + e.getMessage(), e);
        }
    return dCalc
    }

    public func lookupDigest(algorithm: String): AlgorithmIdentifier {
    if (algorithm.endsWith("-SESS"))        {
            algorithm = algorithm.slice(0, algorithm.size - "-SESS".length()) {
    }
    if (algorithm == "SHA-512-256")        {
            return digestAlgorithmIdentifierFinder.find(NISTObjectIdentifiers.id_sha512_256) {
    }
    return digestAlgorithmIdentifierFinder.find(algorithm)
    }

    public func update(dOut: OutputStream, value: Array<Rune>) {
    dOut.write(Strings.toUTF8ByteArray(value))
    }

    public func makeNonce(len: Int64): String {
    let b: Array<Int8> = Array<Int8>(len)
    nonceGenerator.nextBytes(b)
    // -DM Hex.toHexString
    exString        return Hex.toHexString(b)
    }

}