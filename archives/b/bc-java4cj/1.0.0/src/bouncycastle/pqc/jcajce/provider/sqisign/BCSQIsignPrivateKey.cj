// BCSQIsignPrivateKey.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.sqisign.BCSQIsignPrivateKey
// 模块: bouncycastle::pqc::jcajce::provider::sqisign

use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::pqc::crypto::sqisign::SQIsignPrivateKeyParameters
use bouncycastle::pqc::crypto::util::PrivateKeyFactory
use bouncycastle::pqc::crypto::util::PrivateKeyInfoFactory
use bouncycastle::pqc::jcajce::interfaces::SQIsignKey
use bouncycastle::pqc::jcajce::spec::SQIsignParameterSpec
use bouncycastle::util::Arrays
use std::io
use std::security

interface BCSQIsignPrivateKey {

    public func init(keyInfo: PrivateKeyInfo) {
    this.attributes = keyInfo.getAttributes()
    this.params = (SQIsignPrivateKeyParameters)PrivateKeyFactory.createKey(keyInfo)
    }

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (o instanceof BCSQIsignPrivateKey)        {
            BCSQIsignPrivateKey otherKey = (BCSQIsignPrivateKey)o;
            return Arrays.constantTimeAreEqual(params.getEncoded(), otherKey.params.getEncoded()) {
    }
    return false
    }

    public func hashCode(): Int64 {
    return getParameterSpec().hashCode()
    }

    public func getAlgorithm(): String {
    return params.getParameters().getName()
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

    public func getParameterSpec(): SQIsignParameterSpec {
    return SQIsignParameterSpec.fromName(params.getParameters().getName())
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