// SignedPublicKeyAndChallenge.cj — 自动翻译
// 源: org.bouncycastle.mozilla.SignedPublicKeyAndChallenge
// 模块: bouncycastle::mozilla

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::DERBitString
use bouncycastle::asn1::mozilla::PublicKeyAndChallenge
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::operator::ContentVerifier
use bouncycastle::operator::ContentVerifierProvider
use bouncycastle::operator::OperatorCreationException
use bouncycastle::util::Encodable
use std::io
use std::security

class SignedPublicKeyAndChallenge {

    public func toASN1Primitive(): ASN1Primitive {
    return spkacSeq.toASN1Primitive()
    }

    public func getPublicKeyAndChallenge(): PublicKeyAndChallenge {
    return spkacSeq.getPublicKeyAndChallenge()
    }

    public func isSignatureValid(verifierProvider: ContentVerifierProvider): Bool {
    let verifier: ContentVerifier = verifierProvider[spkacSeq.getSignatureAlgorithm(])
    let sOut: OutputStream = verifier.getOutputStream()
    spkacSeq.getPublicKeyAndChallenge().encodeTo(sOut, ASN1Encoding.DER)
    sOut.close()
    return verifier.verify(spkacSeq.getSignature().getOctets())
    }

    public func verify(): Bool {
    return verify((String)null)
    }

    public func getSubjectPublicKeyInfo(): SubjectPublicKeyInfo {
    return spkacSeq.getPublicKeyAndChallenge().getSubjectPublicKeyInfo()
    }

    public func getChallenge(): String {
    return spkacSeq.getPublicKeyAndChallenge().getChallenge().getString()
    }

    public func getPublicKey(provider: String): PublicKey {
    let subjectPKInfo: SubjectPublicKeyInfo = spkacSeq.getPublicKeyAndChallenge().getSubjectPublicKeyInfo()
    try        {
            ASN1BitString bStr = new DERBitString(subjectPKInfo);
            X509EncodedKeySpec xspec = new X509EncodedKeySpec(bStr.getOctets());
            

            AlgorithmIdentifier keyAlg = subjectPKInfo.getAlgorithm();

            KeyFactory factory =
                KeyFactory.getInstance(keyAlg.getAlgorithm().getId(),provider);

            return factory.generatePublic(xspec);
                           
        }
    catch (Exception e)        {
            throw new InvalidKeyException("error encoding public key");
        }
    }

    public func getEncoded(): Array<Int8> {
    return toASN1Structure().getEncoded()
    }

}