// BCQRUOVPrivateKey.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.qruov.BCQRUOVPrivateKey
// 模块: bouncycastle::pqc::jcajce::provider::qruov

use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::pqc::crypto::qruov::QRUOVPrivateKeyParameters
use bouncycastle::pqc::crypto::util::PrivateKeyFactory
use bouncycastle::pqc::crypto::util::PrivateKeyInfoFactory
use bouncycastle::pqc::jcajce::interfaces::QRUOVKey
use bouncycastle::pqc::jcajce::spec::QRUOVParameterSpec
use bouncycastle::util::Arrays
use bouncycastle::util::Strings
use std::io
use std::security

interface BCQRUOVPrivateKey {

    public func init(keyInfo: PrivateKeyInfo) {
    this.attributes = keyInfo.getAttributes()
    this.params = (QRUOVPrivateKeyParameters)PrivateKeyFactory.createKey(keyInfo)
    }

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (o instanceof BCQRUOVPrivateKey)        {
            BCQRUOVPrivateKey otherKey = (BCQRUOVPrivateKey)o;
            return Arrays.constantTimeAreEqual(params.getEncoded(), otherKey.params.getEncoded()) {
    }
    return false
    }

    public func hashCode(): Int64 {
    // QR-UOV private keys require package-private engine routines to expand the public key from seeds.
    m seeds.        return getAlgorithm().hashCode()
    }

    public func getAlgorithm(): String {
    return Strings.toUpperCase(canonicalName())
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

    public func getParameterSpec(): QRUOVParameterSpec {
    return QRUOVParameterSpec.fromName(canonicalName())
    }

    public func getFormat(): String {
    return "PKCS#8"
    }

    public func canonicalName(): String {
    let raw: String = params.getParameters().getName()
    let dash: Int64 = raw.indexOf('-')
    return (if(dash > 0) { raw.slice(0, dash) } else { raw })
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