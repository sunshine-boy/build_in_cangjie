// TrustAnchor.cj — 自动翻译
// 源: org.bouncycastle.jce.cert.TrustAnchor
// 模块: bouncycastle::jce::cert

use bouncycastle::asn1::ASN1InputStream
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Sequence
use std::io
use std::security

class represents {

    public func getTrustedCert(): X509Certificate {
    return trustCert
    }

    public func getCAName(): String {
    return trustName
    }

    public func getCAPublicKey(): PublicKey {
    return trustPublicKey
    }

    public func getNameConstraints(): Array<Int8> {
    return (nameConstraints.clone() as Array<Int8>)
    }

    public func toString(): String {
    let sb: StringBuilder = StringBuilder()
    sb.append("[\n")
    if (getCAPublicKey() != null)        {
            sb.append("  Trusted CA Public Key: ").append(getCAPublicKey()).append('\n');
            sb.append("  Trusted CA Issuer Name: ").append(getCAName()).append('\n') {
    }
    else        {
            sb.append("  Trusted CA cert: ").append(getTrustedCert()).append('\n');
        }
    if (nameConstraints != null)        {
            sb.append("  Name Constraints: ").append(nameConstraints).append('\n') {
    }
    return sb.toString()
    }

    public func checkNameConstraints(data: Array<Int8>) {
    if (data != null)        {
            try
            {
                ByteArrayInputStream inStream = new ByteArrayInputStream(data);
                ASN1InputStream derInStream = new ASN1InputStream(inStream);
                ASN1Object derObject = derInStream.readObject();
                if (!(derObject instanceof ASN1Sequence))
                {
                    throw new IllegalArgumentException(
                            "nameConstraints parameter decoding error");
                }
            }
            catch (IOException ex)
            {
                throw new IllegalArgumentException(
                        "nameConstraints parameter decoding error: " + ex) {
        ;
            }
    }
    }

}