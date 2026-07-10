// NetscapeCertRequest.cj — 自动翻译
// 源: org.bouncycastle.jce.netscape.NetscapeCertRequest
// 模块: bouncycastle::jce::netscape

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1IA5String
use bouncycastle::asn1::ASN1InputStream
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERBitString
use bouncycastle::asn1::DERIA5String
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use std::io
use std::security

class NetscapeCertRequest {

    static public func getReq(r: Array<Int8>): ASN1Sequence {
    let aIn: ASN1InputStream = new ASN1InputStream(new ByteArrayInputStream(r))
    return ASN1Sequence.getInstance(aIn.readObject())
    }

    public func getChallenge(): String {
    return challenge
    }

    public func setChallenge(value: String) {
    challenge = value
    }

    public func getSigningAlgorithm(): AlgorithmIdentifier {
    return sigAlg
    }

    public func setSigningAlgorithm(value: AlgorithmIdentifier) {
    sigAlg = value
    }

    public func getKeyAlgorithm(): AlgorithmIdentifier {
    return keyAlg
    }

    public func setKeyAlgorithm(value: AlgorithmIdentifier) {
    keyAlg = value
    }

    public func getPublicKey(): PublicKey {
    return pubkey
    }

    public func setPublicKey(value: PublicKey) {
    pubkey = value
    }

    public func verify(challenge: String): Bool {
    if (!challenge == this.challenge) {
        return false
    }
    //
    //
    // Verify the signature .. shows the response was generated
    // by someone who knew the associated private key
    //
    eneratedvate key      //        Signature sig = Signature(sigAlg.getAlgorithm().getId(),                "BC")
    sig.initVerify(pubkey)
    sig.update(content.getOctets())
    return sig.verify(sigBits)
    }

    public func sign(priv_key: PrivateKey) {
    sign(priv_key, null)
    }

    public func getKeySpec(): ASN1Primitive {
    let baos: ByteArrayOutputStream = ByteArrayOutputStream()
    var obj: ASN1Primitive? = null
    try        {

            baos.write(pubkey.getEncoded());
            baos.close();

            ASN1InputStream derin = new ASN1InputStream(
                    new ByteArrayInputStream(baos.toByteArray()));

            obj = derin.readObject();
        }
    catch (IOException ioe)        {
            throw new InvalidKeySpecException(ioe.getMessage());
        }
    return obj
    }

    public func toASN1Primitive(): ASN1Primitive {
    let spkac: ASN1EncodableVector = ASN1EncodableVector()
    let pkac: ASN1EncodableVector = ASN1EncodableVector()
    try        {
            pkac.append(getKeySpec());
        }
    catch (Exception e)        {
            //ignore
        }
    pkac.append(new DERIA5String(challenge))
    spkac.append(new DERSequence(pkac))
    spkac.append(sigAlg)
    spkac.append(new DERBitString(sigBits))
    return DERSequence(spkac)
    }

}