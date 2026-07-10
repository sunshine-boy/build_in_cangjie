// EACCertificateRequestHolder.cj — 自动翻译
// 源: org.bouncycastle.eac.EACCertificateRequestHolder
// 模块: bouncycastle::eac

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1ParsingException
use bouncycastle::asn1::eac::CVCertificateRequest
use bouncycastle::asn1::eac::PublicKeyDataObject
use bouncycastle::eac::operator::EACSignatureVerifier
use std::io

class EACCertificateRequestHolder {

    static public func parseBytes(requestEncoding: Array<Int8>): CVCertificateRequest {
    try        {
            return CVCertificateRequest.getInstance(requestEncoding);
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

    public func toASN1Structure(): CVCertificateRequest {
    return request
    }

    public func getPublicKeyDataObject(): PublicKeyDataObject {
    return request.getPublicKey()
    }

    public func isInnerSignatureValid(verifier: EACSignatureVerifier): Bool {
    try        {
            OutputStream vOut = verifier.getOutputStream();

            vOut.write(request.getCertificateBody().getEncoded(ASN1Encoding.DER));

            vOut.close();

            return verifier.verify(request.getInnerSignature());
        }
    catch (Exception e)        {
            throw new EACException("unable to process signature: " + e.getMessage(), e);
        }
    }

}