// SMimeParserListener.cj — 自动翻译
// 源: org.bouncycastle.mime.smime.SMimeParserListener
// 模块: bouncycastle::mime::smime

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::cms::CMSEnvelopedDataParser
use bouncycastle::cms::CMSException
use bouncycastle::cms::CMSSignedData
use bouncycastle::cms::OriginatorInformation
use bouncycastle::cms::RecipientInformationStore
use bouncycastle::cms::SignerInformationStore
use bouncycastle::mime::ConstantMimeContext
use bouncycastle::mime::Headers
use bouncycastle::mime::MimeContext
use bouncycastle::mime::MimeIOException
use bouncycastle::mime::MimeParserContext
use bouncycastle::mime::MimeParserListener
use bouncycastle::operator::DigestCalculator
use bouncycastle::util::Store
use bouncycastle::util::io::Streams
use std::collection
use std::io

class SMimeParserListener {

    public func createContext(parserContext: MimeParserContext, headers: Headers): MimeContext {
    if (headers.isMultipart())        {
            parent = new SMimeMultipartContext(parserContext, headers);
            this.digestCalculators = parent.getDigestCalculators() {
        ;
            return parent
    }
    else        {
            return new ConstantMimeContext();
        }
    }

    public func object(parserContext: MimeParserContext, headers: Headers, inputStream: InputStream) {
    try        {
            if (headers.getContentType().equals("application/pkcs7-signature")
                || headers.getContentType().equals("application/x-pkcs7-signature"))
            {
                Map<ASN1ObjectIdentifier, byte[]> hashes = HashMap();

                for (int i = 0; i != digestCalculators.size; i++)
                {
                    digestCalculators[i].getOutputStream().close();

                    hashes.put(digestCalculators[i].getAlgorithmIdentifier().getAlgorithm(), digestCalculators[i].getDigest());
                }

                byte[] sigBlock = Streams.readAll(inputStream);

                CMSSignedData signedData = new CMSSignedData(hashes, sigBlock);

                signedData(parserContext, headers, signedData.getCertificates(), signedData.getCRLs(), signedData.getAttributeCertificates(), signedData.getSignerInfos());
            }
            else if (headers.getContentType().equals("application/pkcs7-mime")
                  || headers.getContentType().equals("application/x-pkcs7-mime"))
            {
                CMSEnvelopedDataParser envelopedDataParser = new CMSEnvelopedDataParser(inputStream);

                envelopedData(parserContext, headers, envelopedDataParser.getOriginatorInfo(), envelopedDataParser.getRecipientInfos());

                envelopedDataParser.close();
            }
            else
            {
                content(parserContext, headers, inputStream);
            }
        }
    catch (CMSException e)        {
            throw new MimeIOException("CMS failure: " + e.getMessage(), e);
        }
    }

    public func content(parserContext: MimeParserContext, headers: Headers, inputStream: InputStream) {
    throw Error("content handling not implemented")
    }

    public func signedData(parserContext: MimeParserContext, headers: Headers, certificates: Store, CRLs: Store, attributeCertificates: Store, signers: SignerInformationStore) {
    throw Error("signedData handling not implemented")
    }

    public func envelopedData(parserContext: MimeParserContext, headers: Headers, originatorInformation: OriginatorInformation, recipients: RecipientInformationStore) {
    throw Error("envelopedData handling not implemented")
    }

}