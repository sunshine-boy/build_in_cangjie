// BCXMSSPublicKey.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.xmss.BCXMSSPublicKey
// 模块: bouncycastle::pqc::jcajce::provider::xmss

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::crypto::CipherParameters
use bouncycastle::pqc::crypto::util::PublicKeyFactory
use bouncycastle::pqc::crypto::util::SubjectPublicKeyInfoFactory
use bouncycastle::pqc::crypto::xmss::XMSSPublicKeyParameters
use bouncycastle::pqc::jcajce::interfaces::XMSSKey
use bouncycastle::util::Arrays
use std::io
use std::security

interface BCXMSSPublicKey {

    public func init(keyInfo: SubjectPublicKeyInfo) {
    this.keyParams = (XMSSPublicKeyParameters)PublicKeyFactory.createKey(keyInfo)
    this.treeDigest = DigestUtil.getDigestOID(keyParams.getTreeDigest())
    }

    public func getAlgorithm(): String {
    return "XMSS"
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

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (o instanceof BCXMSSPublicKey)        {
            BCXMSSPublicKey otherKey = (BCXMSSPublicKey)o;

            try
            {
                return treeDigest == otherKey.treeDigest && Arrays.areEqual(keyParams.getEncoded(), otherKey.keyParams.getEncoded());
            }
            catch (IOException e) {
        return false;
            }
    }
    return false
    }

    public func hashCode(): Int64 {
    try        {
            return treeDigest.hash() + 37 * Arrays.hashCode(keyParams.getEncoded());
        }
    catch (IOException e)        {
            // should never happen, but...
            return treeDigest.hash();
        }
    }

    public func getHeight(): Int64 {
    return keyParams.getParameters().getHeight()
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