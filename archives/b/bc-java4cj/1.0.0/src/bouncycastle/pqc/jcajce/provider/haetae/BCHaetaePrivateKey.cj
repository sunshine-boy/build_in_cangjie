// BCHaetaePrivateKey.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.haetae.BCHaetaePrivateKey
// 模块: bouncycastle::pqc::jcajce::provider::haetae

use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::pqc::crypto::haetae::HAETAEPrivateKeyParameters
use bouncycastle::pqc::crypto::haetae::HAETAEPublicKeyParameters
use bouncycastle::pqc::crypto::util::PrivateKeyFactory
use bouncycastle::pqc::crypto::util::PrivateKeyInfoFactory
use bouncycastle::pqc::jcajce::interfaces::HaetaeKey
use bouncycastle::pqc::jcajce::spec::HaetaeParameterSpec
use bouncycastle::util::Arrays
use bouncycastle::util::Strings
use std::io
use std::security

interface BCHaetaePrivateKey {

    public func init(keyInfo: PrivateKeyInfo) {
    this.attributes = keyInfo.getAttributes()
    this.params = (HAETAEPrivateKeyParameters) PrivateKeyFactory.createKey(keyInfo)
    }

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (o instanceof BCHaetaePrivateKey)        {
            BCHaetaePrivateKey otherKey = (BCHaetaePrivateKey)o;

            return Arrays.constantTimeAreEqual(params.getEncoded(), otherKey.params.getEncoded()) {
    }
    return false
    }

    public func hashCode(): Int64 {
    return getPublicKey().hashCode()
    }

    public func getPublicKey(): BCHaetaePublicKey {
    let pk: Array<Int8> = Arrays.copyOfRange(params.getSeedSk(), 0, params.getParameters().getPublicKeyBytes())
    return new BCHaetaePublicKey(new HAETAEPublicKeyParameters(params.getParameters(), pk))
    }

    public func getAlgorithm(): String {
    return Strings.toUpperCase(params.getParameters().getName())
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

    public func getParameterSpec(): HaetaeParameterSpec {
    return HaetaeParameterSpec.fromName(params.getParameters().getName())
    }

    public func getFormat(): String {
    return "PKCS#8"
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