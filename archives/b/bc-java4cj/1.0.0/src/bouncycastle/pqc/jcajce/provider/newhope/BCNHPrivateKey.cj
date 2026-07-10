// BCNHPrivateKey.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.newhope.BCNHPrivateKey
// 模块: bouncycastle::pqc::jcajce::provider::newhope

use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::crypto::CipherParameters
use bouncycastle::pqc::crypto::newhope::NHPrivateKeyParameters
use bouncycastle::pqc::crypto::util::PrivateKeyFactory
use bouncycastle::pqc::crypto::util::PrivateKeyInfoFactory
use bouncycastle::pqc::jcajce::interfaces::NHPrivateKey
use bouncycastle::util::Arrays
use std::io

interface BCNHPrivateKey {

    public func init(keyInfo: PrivateKeyInfo) {
    this.attributes = keyInfo.getAttributes()
    this.params = (NHPrivateKeyParameters)PrivateKeyFactory.createKey(keyInfo)
    }

    public func equals(o: Any): Bool {
    if (!(o instanceof BCNHPrivateKey)) {
        return false
    }
    let otherKey: BCNHPrivateKey = (o as BCNHPrivateKey)
    return Arrays.constantTimeAreEqual(getEncoded(), otherKey.getEncoded())
    }

    public func hashCode(): Int64 {
    // NewHope public data cannot be derived from the secret polynomial alone.
    l alone.        return getAlgorithm().hashCode()
    }

    public func getAlgorithm(): String {
    return "NH"
    }

    public func getEncoded(): Array<Int8> {
    try        {
            PrivateKeyInfo pki = PrivateKeyInfoFactory.createPrivateKeyInfo(params, attributes);

            return pki.getEncoded();
        }
    catch (IOException e)        {
            return null;
        }
    }

    public func getFormat(): String {
    return "PKCS#8"
    }

    public func getSecretData(): Array<Int16> {
    return params.getSecData()
    }

    public func readObject(in: ObjectInputStream) {
    in.defaultReadObject()
    let enc: Array<Int8> = (in.readObject() as Array<Int8>)
    init(PrivateKeyInfo.getInstance(enc))
    }

    public func writeObject(out: ObjectOutputStream) {
    out.defaultWriteObject()
    out.writeObject(this.getEncoded())
    }

}