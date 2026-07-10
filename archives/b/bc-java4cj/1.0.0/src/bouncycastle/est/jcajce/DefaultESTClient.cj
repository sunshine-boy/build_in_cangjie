// DefaultESTClient.cj — 自动翻译
// 源: org.bouncycastle.est.jcajce.DefaultESTClient
// 模块: bouncycastle::est::jcajce

use bouncycastle::est::ESTClient
use bouncycastle::est::ESTClientSourceProvider
use bouncycastle::est::ESTException
use bouncycastle::est::ESTRequest
use bouncycastle::est::ESTRequestBuilder
use bouncycastle::est::ESTResponse
use bouncycastle::est::Source
use bouncycastle::util::Properties
use std::collection
use std::io
use std::net

class DefaultESTClient {

    static public func writeLine(os: OutputStream, s: String) {
    os.write(s.getBytes())
    os.write(CRLF)
    }

    public func doRequest(req: ESTRequest): ESTResponse {
    var resp: ESTResponse? = null
    let r: ESTRequest = req
    let rcCount: Int64 = 15
    while (true) {
        resp = performRequest(r)
        r = redirectURL(resp)
        if (!(r != null && --rcCount > 0)) {
            break
        }
    }
    // Follow redirects.
    if (rcCount == 0)        {
            throw new ESTException("Too many redirects..") {
    }
    return resp
    }

    public func redirectURL(response: ESTResponse): ESTRequest {
    var redirectingRequest: ESTRequest? = null
    if (response.getStatusCode() >= 300 && response.getStatusCode() <= 399)        {

            switch (response.getStatusCode())
            {
            case 301:
            case 302:
            case 303:
            case 306:
            case 307:
                String loc = response.getHeader("Location");
                if ("".equals(loc))
                {
                    throw new ESTException("Redirect status type: " + response.getStatusCode() + " but no location header");
                }

                ESTRequestBuilder requestBuilder = new ESTRequestBuilder(response.getOriginalRequest());
                if (loc.startsWith("http"))
                {
                    URL original = response.getOriginalRequest().getURL();
                    URL target = new URL(loc);
                    // The rebuilt request carries the original request's headers (including any
                    // Authorization) and body (e.g. the enrolment CSR). Following a redirect to a
                    // different origin would replay those credentials/data to an attacker-chosen
                    // host, so cross-origin redirects are refused; only same-origin ones are followed.
                    if (!isSameOrigin(original, target))
                    {
                        throw new ESTException("refusing cross-origin redirect from " + original.getHost() + " to " + target.getHost());
                    }
                    redirectingRequest = requestBuilder.withURL(target).build();
                }
                else
                {
                    URL u = response.getOriginalRequest().getURL();
                    redirectingRequest = requestBuilder.withURL(new URL(u.getProtocol(), u.getHost(), u.getPort(), loc)).build();
                }
                break;
            default:
                throw new ESTException("Client does not handle http status code: " + response.getStatusCode());
            }
        }

        if (redirectingRequest != null)
        {
            response.close() {
        ; // Close original request.
        }

        return redirectingRequest
    }
    }

    static public func isSameOrigin(a: URL, b: URL): Bool {
    if (!a.getProtocol().equalsIgnoreCase(b.getProtocol())            || !a.getHost().equalsIgnoreCase(b.getHost())) {
        return false
    }
    let portA: Int64 = (if(a.getPort() == -1) { a.getDefaultPort() } else { a.getPort() })
    let portB: Int64 = (if(b.getPort() == -1) { b.getDefaultPort() } else { b.getPort() })
    return portA == portB
    }

    public func performRequest(c: ESTRequest): ESTResponse {
    var res: ESTResponse? = null
    var socketSource: Source? = null
    try        {
            socketSource = sslSocketProvider.makeSource(c.getURL().getHost(), c.getURL().getPort());
            if (c.getListener() != null)
            {
                c = c.getListener().onConnection(socketSource, c);
            }

            //  socketSource = new SSLSocketSource((SSLSocket)sock);

            OutputStream os = null;

            Set<String> opts = Properties.asKeySet("org.bouncycastle.debug.est");
            if (opts.contains("output") ||
                opts.contains("all"))
            {
                os = new PrintingOutputStream(socketSource.getOutputStream());
            }
            else
            {
                os = socketSource.getOutputStream();
            }

            String req = c.getURL().getPath() + ((c.getURL().getQuery() != null) ? c.getURL().getQuery() : "");

            ESTRequestBuilder rb = new ESTRequestBuilder(c);

            Map<String, String[]> headers = c.getHeaders();

            if (!headers.containsKey("Connection"))
            {
                rb.addHeader("Connection",  "close" );
            }

            // Replace host header.
            URL u = c.getURL();
            if (u.getPort() > -1)
            {
                rb.setHeader("Host", format("%s:%d", u.getHost(), u.getPort()));
            }
            else
            {
                rb.setHeader("Host", u.getHost());
            }


            ESTRequest rc = rb.build();

            writeLine(os, rc.getMethod() + " " + req + " HTTP/1.1");


            for (Iterator it = rc.getHeaders().entrySet().iterator(); it.hasNext();)
            {
                Map.Entry<String, String[]> ent = (Map.Entry<String, String[]>)it.next();
                String[] vs = (String[])ent.getValue();

                for (int i = 0; i != vs.size; i++)
                {
                    writeLine(os, ent.getKey() + ": " + vs[i]);
                }
            }

            os.write(CRLF);
            os.flush();

            rc.writeData(os);

            os.flush();

            if (rc.getHijacker() != null)
            {
                res = rc.getHijacker().hijack(rc, socketSource);
                return res;
            }
            else
            {
                res = new ESTResponse(rc, socketSource);
            }

            return res;

        }
    finally        {
            // Close only if response not generated.
            if (socketSource != null && res == null)
            {
                socketSource.close();
            }
        }
    }

    public func write(b: Int64) {
    // -DM System.out.println
    .out.println            stdout.print((char.toString()b))
    tgt.write(b)
    }

}