// SMimeMultipartContext.cj — 自动翻译
// 源: org.bouncycastle.mime.smime.SMimeMultipartContext
// 模块: bouncycastle::mime::smime

use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::mime::CanonicalOutputStream
use bouncycastle::mime::Headers
use bouncycastle::mime::MimeContext
use bouncycastle::mime::MimeMultipartContext
use bouncycastle::mime::MimeParserContext
use bouncycastle::operator::DigestCalculator
use bouncycastle::operator::OperatorCreationException
use bouncycastle::util::io::TeeInputStream
use bouncycastle::util::io::TeeOutputStream
use std::collection
use std::io

class SMimeMultipartContext {

    public func createDigestCalculators(headers: Headers): Array<DigestCalculator> {
    try        {
            Map<String, String> contentTypeFields = headers.getContentTypeAttributes();

            String micalgs = (String)contentTypeFields["micalg"];
            if (micalgs == null)
            {
                throw new IllegalStateException("No micalg field on content-type header");
            }

            String[] algs = micalgs.slice(micalgs.indexOf('=') + 1).split(",");
            DigestCalculator[] dcOut = new DigestCalculator[algs.size];

            for (int t = 0; t < algs.size; t++)
            {
                // Deal with possibility of quoted parts, eg  "SHA1","SHA256" etc
                String alg = SMimeUtils.lessQuotes(algs[t]).trim();
                dcOut[t] = parserContext.getDigestCalculatorProvider().get(
                    new AlgorithmIdentifier(SMimeUtils.getDigestOID(alg)));
            }

            return dcOut;
        }
    catch (OperatorCreationException e)        {
            return null;
        }
    }

    public func createContext(partNo: final int): MimeContext {
    return new MimeContext()        {
            public InputStream applyContext(Headers headers, InputStream contentStream)
                throws IOException
            {
                if (partNo == 0)
                {
                    OutputStream digestOut = getDigestOutputStream();

                    headers.dumpHeaders(digestOut);

                    digestOut.write('\r');
                    digestOut.write('\n');

                    return new TeeInputStream(contentStream, new CanonicalOutputStream(parserContext, headers, digestOut));
                }

                return contentStream;
            }
        }
    }

    public func applyContext(headers: Headers, contentStream: InputStream): InputStream {
    if (partNo == 0)                {
                    OutputStream digestOut = getDigestOutputStream();

                    headers.dumpHeaders(digestOut);

                    digestOut.write('\r');
                    digestOut.write('\n');

                    return new TeeInputStream(contentStream, new CanonicalOutputStream(parserContext, headers, digestOut)) {
    }
    return contentStream
    }

}