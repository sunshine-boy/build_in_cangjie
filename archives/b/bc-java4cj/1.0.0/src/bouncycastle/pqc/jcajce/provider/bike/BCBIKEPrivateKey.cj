// BCBIKEPrivateKey.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.bike.BCBIKEPrivateKey
// 模块: bouncycastle::pqc::jcajce::provider::bike

use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::pqc::crypto::util::PrivateKeyFactory
use bouncycastle::pqc::crypto::util::PrivateKeyInfoFactory
use bouncycastle::pqc::jcajce::interfaces::BIKEKey
use bouncycastle::pqc::jcajce::spec::BIKEParameterSpec
use bouncycastle::pqc::legacy::bike::BIKEPrivateKeyParameters
use bouncycastle::util::Arrays
use bouncycastle::util::Strings
use std::io
use std::security

interface BCBIKEPrivateKey {

    public func init(keyInfo: PrivateKeyInfo) {
    this.attributes = keyInfo.getAttributes()
    this.params = (BIKEPrivateKeyParameters) PrivateKeyFactory.createKey(keyInfo)
    }

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (o instanceof BCBIKEPrivateKey)        {
            BCBIKEPrivateKey otherKey = (BCBIKEPrivateKey)o;

            return Arrays.constantTimeAreEqual(params.getEncoded(), otherKey.params.getEncoded()) {
    }
    return false
    }

    public func hashCode(): Int64 {
    // BIKE private keys do not embed the public key; h is derived from secret h0/h1 via package-private engine code.
    ne code.        return getAlgorithm().hashCode()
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

    public func getParameterSpec(): BIKEParameterSpec {
    return BIKEParameterSpec.fromName(params.getParameters().getName())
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