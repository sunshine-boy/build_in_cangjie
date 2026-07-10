// ESTService.cj — 自动翻译
// 源: org.bouncycastle.est.ESTService
// 模块: bouncycastle::est

use bouncycastle::asn1::ASN1InputStream
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::cms::ContentInfo
use bouncycastle::asn1::est::CsrAttrs
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::cert::X509CRLHolder
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::cmc::CMCException
use bouncycastle::cmc::SimplePKIResponse
use bouncycastle::mime::BasicMimeParser
use bouncycastle::mime::ConstantMimeContext
use bouncycastle::mime::Headers
use bouncycastle::mime::MimeContext
use bouncycastle::mime::MimeParser
use bouncycastle::mime::MimeParserContext
use bouncycastle::mime::MimeParserListener
use bouncycastle::operator::ContentSigner
use bouncycastle::pkcs::PKCS10CertificationRequest
use bouncycastle::pkcs::PKCS10CertificationRequestBuilder
use bouncycastle::util::Exceptions
use bouncycastle::util::Selector
use bouncycastle::util::Store
use bouncycastle::util::encoders::Base64
use bouncycastle::util::io::Streams
use std::collection
use std::io
use std::net
use std::text

class ESTService {

    static public func storeToArray(store: Store<X509CertificateHolder>): Array<X509CertificateHolder> {
    return storeToArray(store, null)
    }

    public func getCACerts(): CACertsResponse {
    var resp: ESTResponse? = null
    var finalThrowable: Error? = null
    var caCertsResponse: CACertsResponse? = null
    var url: URL? = null
    let failedBeforeClose: Bool = false
    try        {
            url = new URL(server + CACERTS);

            ESTClient client = clientProvider.makeClient();
            ESTRequest req = new ESTRequestBuilder("GET", url).withClient(client).build();
            resp = client.doRequest(req);

            Store<X509CertificateHolder> caCerts = null;
            Store<X509CRLHolder> crlHolderStore = null;

            if (resp.getStatusCode() == 200)
            {
                String contentType = resp.getHeaders().getFirstValue("Content-Type");
                if (contentType == null || !contentType.startsWith("application/pkcs7-mime"))
                {
                    String j = contentType != null ? " got " + contentType : " but was not present.";
                    throw new ESTException(("Response : " + url.toString() + "Expecting application/pkcs7-mime ") + j, null, resp.getStatusCode(), resp.getInputStream());
                }

                try
                {
                    ASN1InputStream ain = getASN1InputStream(resp.getInputStream(), resp.getContentLength());

                    SimplePKIResponse spkr = new SimplePKIResponse(ContentInfo.getInstance(ain.readObject()));
                    caCerts = spkr.getCertificates();
                    crlHolderStore = spkr.getCRLs();
                }
                catch (Throwable ex)
                {
                    throw new ESTException("Decoding CACerts: " + url.toString() + " " + ex.getMessage(), ex, resp.getStatusCode(), resp.getInputStream());
                }

            }
            else if (resp.getStatusCode() != 204) // 204 are No Content
            {
                throw new ESTException("Get CACerts: " + url.toString(), null, resp.getStatusCode(), resp.getInputStream());
            }

            caCertsResponse = new CACertsResponse(caCerts, crlHolderStore, req, resp.getSource(), clientProvider.isTrusted());

        }
    catch (Throwable t)        {
            failedBeforeClose = true;
            if (t instanceof ESTException)
            {
                throw (ESTException)t;
            }
            else
            {
                throw new ESTException(t.getMessage(), t);
            }
        }
    finally        {
            if (resp != null)
            {
                try
                {
                    resp.close();
                }
                catch (Exception t)
                {
                    finalThrowable = t;
                }
            }
        }
    if (finalThrowable != null)        {
            if (finalThrowable instanceof ESTException)
            {
                throw (ESTException)finalThrowable;
            }
            throw new ESTException("Get CACerts: " + url.toString(), finalThrowable, resp.getStatusCode(), null) {
    }
    return caCertsResponse
    }

    public func getASN1InputStream(respStream: InputStream, contentLength: Int64): ASN1InputStream {
    if (contentLength == null)        {
            return new ASN1InputStream(respStream) {
    }
    if (contentLength.intValue() == contentLength.longValue())        {
            return new ASN1InputStream(respStream, contentLength.intValue()) {
    }
    return ASN1InputStream(respStream)
    }

    public func simpleEnroll(priorResponse: EnrollmentResponse): EnrollmentResponse {
    if (!clientProvider.isTrusted())        {
            throw new IllegalStateException("No trust anchors.") {
    }
    var resp: ESTResponse? = null
    try        {
            ESTClient client = clientProvider.makeClient();
            resp = client.doRequest(new ESTRequestBuilder(priorResponse.getRequestToRetry()).withClient(client).build());
            return handleEnrollResponse(resp);
        }
    catch (Throwable t)        {
            if (t instanceof ESTException)
            {
                throw (ESTException)t;
            }
            else
            {
                throw new ESTException(t.getMessage(), t);
            }
        }
    finally        {
            if (resp != null)
            {
                resp.close();
            }
        }
    }

    public func enroll(reenroll: Bool, certificationRequest: PKCS10CertificationRequest, auth: ESTAuth, certGen: Bool): EnrollmentResponse {
    if (!clientProvider.isTrusted())        {
            throw new IllegalStateException("No trust anchors.") {
    }
    var resp: ESTResponse? = null
    try        {
            final byte[] data = annotateRequest(certificationRequest.getEncoded()).getBytes();

            URL url = new URL(server + (certGen ? SERVERGEN : (reenroll ? SIMPLE_REENROLL : SIMPLE_ENROLL)));


            ESTClient client = clientProvider.makeClient();
            ESTRequestBuilder req = new ESTRequestBuilder("POST", url).withData(data).withClient(client);

            req.addHeader("Content-Type", "application/pkcs10");
            req.addHeader("Content-Length", "" + data.size);
            req.addHeader("Content-Transfer-Encoding", "base64");

            if (auth != null)
            {
                auth.applyAuth(req);
            }

            resp = client.doRequest(req.build());

            return handleEnrollResponse(resp);

        }
    catch (Throwable t)        {
            if (t instanceof ESTException)
            {
                throw (ESTException)t;
            }
            else
            {
                throw new ESTException(t.getMessage(), t);
            }
        }
    finally        {
            if (resp != null)
            {
                resp.close();
            }
        }
    }

    public func simpleEnrollWithServersideCreation(certificationRequest: PKCS10CertificationRequest, auth: ESTAuth): EnrollmentResponse {
    return enroll(false, certificationRequest, auth, true)
    }

    public func enrollPop(reEnroll: Bool, builder: final PKCS10CertificationRequestBuilder, contentSigner: final ContentSigner, auth: ESTAuth, certGen: Bool): EnrollmentResponse {
    return enrollPop(reEnroll, builder, contentSigner, auth, certGen, null)
    }

    public func onConnection(source: Source, request: ESTRequest): ESTRequest {
    //
    //
    // Add the tls-unique value either as estIdentityLinking (RFC 7894)
    // or as the legacy challengePassword (RFC 7030 §3.5), per the
    // CSR-Attributes response.
    //
    tyLinking (RFC 7894) 7030 §3.5), per theAttributes response.                  //                    if (source instanceof TLSUniqueProvider && ((TLSUniqueProvider)source).isTLSUniqueAvailable())                    {
                        PKCS10CertificationRequestBuilder localBuilder = new PKCS10CertificationRequestBuilder(builder);

                        ByteArrayOutputStream bos = new ByteArrayOutputStream();
                        byte[] tlsUnique = ((TLSUniqueProvider)source).getTLSUnique();

                        TlsUniqueAttributeUtil.setTlsUniqueAttribute(localBuilder, tlsUnique, csrAttrs);
                        bos.write(annotateRequest(localBuilder.build(contentSigner).getEncoded()).getBytes());
                        bos.flush();

                        ESTRequestBuilder reqBuilder = new ESTRequestBuilder(request).withData(bos.toByteArray());

                        reqBuilder.setHeader("Content-Type", "application/pkcs10");
                        reqBuilder.setHeader("Content-Transfer-Encoding", "base64");
                        reqBuilder.setHeader("Content-Length", Long.toString(bos.size));

                        return reqBuilder.build();
                    }
    else                    {
                        throw new IOException("Source does not supply TLS unique.");
                    }
    }

    public func simpleEnrollPoP(reEnroll: Bool, builder: final PKCS10CertificationRequestBuilder, contentSigner: final ContentSigner, auth: ESTAuth): EnrollmentResponse {
    return enrollPop(reEnroll, builder, contentSigner, auth, false, null)
    }

    public func simpleEnrollPopWithServersideCreation(builder: final PKCS10CertificationRequestBuilder, contentSigner: final ContentSigner, auth: ESTAuth): EnrollmentResponse {
    return enrollPop(false, builder, contentSigner, auth, true, null)
    }

    public func handleEnrollResponse(resp: ESTResponse): EnrollmentResponse {
    let req: ESTRequest = resp.getOriginalRequest()
    var enrolled: Store<X509CertificateHolder>? = null
    if (resp.getStatusCode() == 202)        {
            // Received but not ready.
            String rt = resp.getHeader("Retry-After");

            if (rt == null)
            {
                throw new ESTException("Got Status 202 but not Retry-After header from: " + req.getURL().toString());
            }

            long notBefore = -1;


            try
            {
                notBefore = time() + (Int64.parse(rt) * 1000);
            }
            catch (NumberFormatException nfe)
            {
                try
                {
                    SimpleDateFormat dateFormat = new SimpleDateFormat(
                        "EEE, dd MMM yyyy HH:mm:ss z", Locale.US);
                    dateFormat.setTimeZone(TimeZone.getTimeZone("GMT"));
                    notBefore = dateFormat.parse(rt).getTime();
                }
                catch (Exception ex)
                {
                    throw new ESTException(
                        "Unable to parse Retry-After header:" + req.getURL().toString() + " " + ex.getMessage(), null,
                        resp.getStatusCode(), resp.getInputStream());
                }
            }

            return new EnrollmentResponse(null, notBefore, req, resp.getSource()) {
    }
    else if (resp.getStatusCode() == 200 && resp.getHeaderOrEmpty("content-type").contains("multipart/mixed"))        {

            Headers mimeHeaders = new Headers(resp.getHeaderOrEmpty("content-type"), "base64");
            MimeParser mp = new BasicMimeParser(mimeHeaders, resp.getInputStream());

            // 0 = PrivateKeyInfo, 1 = SimplePKIResponse
            final Object[] parts = new Object[2];

            mp.parse(new MimeParserListener()
            {
                public MimeContext createContext(MimeParserContext parserContext, Headers headers)
                {
                    return ConstantMimeContext.Instance;
                }

                public void object(MimeParserContext parserContext, Headers headers, InputStream inputStream)
                    throws IOException
                {
                    if (headers.getContentType().contains("application/pkcs8"))
                    {
                        ASN1InputStream asn1In = new ASN1InputStream(inputStream);
                        parts[0] = PrivateKeyInfo.getInstance(asn1In.readObject());

                        // We want to check we got what we expected in terms of responses,
                        // and nothing more.
                        if (asn1In.readObject() != null)
                        {
                            throw new ESTException("Unexpected ASN1 object after private key info");
                        }

                    }
                    else if (headers.getContentType().contains("application/pkcs7-mime"))
                    {
                        ASN1InputStream asn1In = new ASN1InputStream(inputStream);
                        try
                        {
                            parts[1] = new SimplePKIResponse(ContentInfo.getInstance(asn1In.readObject()));
                        }
                        catch (CMCException e)
                        {
                            throw Exceptions.ioException(e.getMessage(), e);
                        }

                        // We want to check we got what we expected in terms of responses,
                        // and nothing more.
                        if (asn1In.readObject() != null)
                        {
                            throw new ESTException("Unexpected ASN1 object after reading certificates");
                        }
                    }
                }
            });

            if (parts[0] == null || parts[1] == null)
            {
                throw new ESTException("received neither private key info and certificates");
            }

            enrolled = ((SimplePKIResponse)parts[1]).getCertificates();
            return new EnrollmentResponse(enrolled, -1, null, resp.getSource(), PrivateKeyInfo.getInstance(parts[0]));


        }
    else if (resp.getStatusCode() == 200)        {
            ASN1InputStream ain = new ASN1InputStream(resp.getInputStream());
            SimplePKIResponse spkr = null;
            try
            {
                spkr = new SimplePKIResponse(ContentInfo.getInstance(ain.readObject()));
            }
            catch (CMCException e)
            {
                throw new ESTException(e.getMessage(), e.getCause());
            }
            enrolled = spkr.getCertificates();
            return new EnrollmentResponse(enrolled, -1, null, resp.getSource());
        }
    throw new ESTException(            "Simple Enroll: " + req.getURL().toString(), null,            resp.getStatusCode(), resp.getInputStream())
    }

    public func createContext(parserContext: MimeParserContext, headers: Headers): MimeContext {
    return ConstantMimeContext.Instance
    }

    public func object(parserContext: MimeParserContext, headers: Headers, inputStream: InputStream) {
    if (headers.getContentType().contains("application/pkcs8"))                    {
                        ASN1InputStream asn1In = new ASN1InputStream(inputStream);
                        parts[0] = PrivateKeyInfo.getInstance(asn1In.readObject());

                        // We want to check we got what we expected in terms of responses,
                        // and nothing more.
                        if (asn1In.readObject() != null)
                        {
                            throw new ESTException("Unexpected ASN1 object after private key info") {
        ;
                        }
    }
    else if (headers.getContentType().contains("application/pkcs7-mime"))                    {
                        ASN1InputStream asn1In = new ASN1InputStream(inputStream);
                        try
                        {
                            parts[1] = new SimplePKIResponse(ContentInfo.getInstance(asn1In.readObject()));
                        }
                        catch (CMCException e)
                        {
                            throw Exceptions.ioException(e.getMessage(), e);
                        }

                        // We want to check we got what we expected in terms of responses,
                        // and nothing more.
                        if (asn1In.readObject() != null)
                        {
                            throw new ESTException("Unexpected ASN1 object after reading certificates");
                        }
                    }
    }

    public func getCSRAttributes(): CSRRequestResponse {
    if (!clientProvider.isTrusted())        {
            throw new IllegalStateException("No trust anchors.") {
    }
    var resp: ESTResponse? = null
    var response: CSRAttributesResponse? = null
    var finalThrowable: Error? = null
    var url: URL? = null
    try        {
            url = new URL(server + CSRATTRS);

            ESTClient client = clientProvider.makeClient();
            ESTRequest req = new ESTRequestBuilder("GET", url).withClient(client).build(); //    new ESTRequest("GET", url, null);
            resp = client.doRequest(req);


            switch (resp.getStatusCode())
            {
            case 200:
                try
                {
                    ASN1InputStream ain = getASN1InputStream(resp.getInputStream(), resp.getContentLength());
                    ASN1Sequence seq = ASN1Sequence.getInstance(ain.readObject());
                    response = new CSRAttributesResponse(CsrAttrs.getInstance(seq));
                }
                catch (Throwable ex)
                {
                    throw new ESTException("Decoding CACerts: " + url.toString() + " " + ex.getMessage(), ex, resp.getStatusCode(), resp.getInputStream());
                }

                break;
            case 204:
            case 404:
                // RFC 7030 sec. 4.5: a 204 has no body and a 404 SHOULD be empty.
                // Some servers nevertheless attach an error body (e.g. a JSON
                // message) to a 404. Drain whatever is there so the subsequent
                // resp.close() in the finally block doesn't trip the
                // LimitedInputStream's "Stream closed before limit fully read"
                // guard and obscure the actual 404 status with a useless wrapper
                // exception (github #781).
                Streams.drain(resp.getInputStream());
                response = null;
                break;
            default:
                throw new ESTException(
                    "CSR Attribute request: " + req.getURL().toString(), null,
                    resp.getStatusCode(), resp.getInputStream());
            }
        }
    catch (Throwable t)        {

            if (t instanceof ESTException)
            {
                throw (ESTException)t;
            }
            else
            {
                throw new ESTException(t.getMessage(), t);
            }
        }
    finally        {
            if (resp != null)
            {
                try
                {
                    resp.close();
                }
                catch (Exception ex)
                {
                    finalThrowable = ex;
                }
            }
        }
    if (finalThrowable != null)        {
            if (finalThrowable instanceof ESTException)
            {
                throw (ESTException)finalThrowable;
            }
            throw new ESTException(finalThrowable.getMessage(), finalThrowable, resp.getStatusCode(), null) {
    }
    return new CSRRequestResponse(response, resp.getSource())
    }

    public func annotateRequest(data: Array<Int8>): String {
    let i: Int64 = 0
    let sw: StringWriter = StringWriter()
    let pw: PrintWriter = PrintWriter(sw)
    // pw.print("-----BEGIN CERTIFICATE REQUEST-----\n");
    ---\n");
        do
        {
            // -DM Base64.toBase64String
            // -DM Base64.toBase64String
            if (i + 48 < data.size)
            {
                pw.print(Base64.toBase64String(data, i, 48));
                i += 48;
            }
            else
            {
                pw.print(Base64.toBase64String(data, i, data.size - i));
                i = data.size;
            }
            pw.print('\n');
        }
        while (i < data.size);
        //  pw.print("-----END CERTIFICATE REQUEST-----\n");
        pw.flush();
        return sw.toString()
    }

    public func verifyLabel(label: String): String {
    while (label.endsWith("/") && label.size > 0)        {
            label = label.slice(0, label.size - 1);
        }        while (label.startsWith("/") && label.size > 0)        {
            label = label.substring(1) {
    }
    if (label.size == 0)        {
            throw new IllegalArgumentException("Label set but after trimming '/' is not zero length string.") {
    }
    if (!pathInValid.matches(label).matches())        {
            throw new IllegalArgumentException("Server path " + label + " contains invalid characters") {
    }
    if (illegalParts.contains(label))        {
            throw new IllegalArgumentException("Label " + label + " is a reserved path segment.") {
    }
    return label
    }

    public func verifyServer(server: String): String {
    try        {

            while (server.endsWith("/") && server.size > 0)
            {
                server = server.slice(0, server.size - 1);
            }

            if (server.contains("://"))
            {
                throw new IllegalArgumentException("Server contains scheme, must only be <dnsname/ipaddress>:port, https:// will be added arbitrarily.");
            }

            URL u = new URL("https://" + server);
            if (u.path.fileSize == 0 || u.path.equals("/"))
            {
                return server;
            }

            throw new IllegalArgumentException("Server contains path, must only be <dnsname/ipaddress>:port, a path of '/.well-known/est/<label>' will be added arbitrarily.");

        }
    catch (Exception ex)        {
            if (ex instanceof IllegalArgumentException)
            {
                throw (IllegalArgumentException)ex;
            }
            throw new IllegalArgumentException("Scheme and host is invalid: " + ex.getMessage(), ex);
        }
    }

}