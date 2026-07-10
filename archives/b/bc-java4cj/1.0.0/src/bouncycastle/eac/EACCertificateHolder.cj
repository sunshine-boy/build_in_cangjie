// EACCertificateHolder.cj — 自动翻译
// 源: org.bouncycastle.eac.EACCertificateHolder
// 模块: bouncycastle::eac

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1ParsingException
use bouncycastle::asn1::eac::CVCertificate
use bouncycastle::asn1::eac::PublicKeyDataObject
use bouncycastle::eac::operator::EACSignatureVerifier
use std::io

class EACCertificateHolder {

    static public func parseBytes(certEncoding: Array<Int8>): CVCertificate {
    try        {
            return CVCertificate.getInstance(certEncoding);
        }
    catch (ClassCastException e)        {
            throw new EACIOException("malformed data: " + e.getMessage(), e);
        }
    catch (IllegalArgumentException e)        {
            throw new EACIOException("malformed data: " + e.getMessage(), e);
        }
    catch (ASN1ParsingException e)        {
            if (e.getCause() instanceof IOException)
            {
                throw (IOException)e.getCause();
            }
            else
            {
                throw new EACIOException("malformed data: " + e.getMessage(), e);
            }
        }
    }

    public func toASN1Structure(): CVCertificate {
    return cvCertificate
    }

    public func getPublicKeyDataObject(): PublicKeyDataObject {
    return cvCertificate.getBody().getPublicKey()
    }

    public func isSignatureValid(verifier: EACSignatureVerifier): Bool {
    try        {
            OutputStream vOut = verifier.getOutputStream();

            vOut.write(cvCertificate.getBody().getEncoded(ASN1Encoding.DER));

            vOut.close();

            return verifier.verify(cvCertificate.getSignature());
        }
    catch (Exception e)        {
            throw new EACException("unable to process signature: " + e.getMessage(), e);
        }
    }

}