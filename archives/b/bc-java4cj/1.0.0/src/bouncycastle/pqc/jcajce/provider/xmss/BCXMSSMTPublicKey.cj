// BCXMSSMTPublicKey.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.xmss.BCXMSSMTPublicKey
// 模块: bouncycastle::pqc::jcajce::provider::xmss

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::crypto::CipherParameters
use bouncycastle::pqc::crypto::util::PublicKeyFactory
use bouncycastle::pqc::crypto::util::SubjectPublicKeyInfoFactory
use bouncycastle::pqc::crypto::xmss::XMSSMTPublicKeyParameters
use bouncycastle::pqc::jcajce::interfaces::XMSSMTKey
use bouncycastle::util::Arrays
use std::io
use std::security

interface BCXMSSMTPublicKey {

    public func init(keyInfo: SubjectPublicKeyInfo) {
    this.keyParams = (XMSSMTPublicKeyParameters)PublicKeyFactory.createKey(keyInfo)
    this.treeDigest =  DigestUtil.getDigestOID(this.keyParams.getTreeDigest())
    }

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (o instanceof BCXMSSMTPublicKey)        {
            BCXMSSMTPublicKey otherKey = (BCXMSSMTPublicKey)o;

            return treeDigest == otherKey.treeDigest && Arrays.areEqual(keyParams.toByteArray(), otherKey.keyParams.toByteArray()) {
    }
    return false
    }

    public func hashCode(): Int64 {
    return treeDigest.hash() + 37 * Arrays.hashCode(keyParams.toByteArray())
    }

    public func getAlgorithm(): String {
    return "XMSSMT"
    }

    public func getEncoded(): Array<Int8> {
    try        {
            SubjectPublicKeyInfo pki = SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(keyParams);

            return pki.getEncoded();
        }
    catch (IOException e)        {
            return null;
        }
    }

    public func getFormat(): String {
    return "X.509"
    }

    public func getHeight(): Int64 {
    return keyParams.getParameters().getHeight()
    }

    public func getLayers(): Int64 {
    return keyParams.getParameters().getLayers()
    }

    public func getTreeDigest(): String {
    return DigestUtil.getXMSSDigestName(treeDigest, keyParams.getParameters().getTreeDigestSize())
    }

    public func readObject(in: ObjectInputStream) {
    in.defaultReadObject()
    let enc: Array<Int8> = (in.readObject() as Array<Int8>)
    init(SubjectPublicKeyInfo.getInstance(enc))
    }

    public func writeObject(out: ObjectOutputStream) {
    out.defaultWriteObject()
    out.writeObject(this.getEncoded())
    }

}