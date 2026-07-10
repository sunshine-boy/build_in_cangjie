// BCSNTRUPrimePrivateKey.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.ntruprime.BCSNTRUPrimePrivateKey
// 模块: bouncycastle::pqc::jcajce::provider::ntruprime

use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::pqc::crypto::ntruprime::SNTRUPrimePrivateKeyParameters
use bouncycastle::pqc::crypto::ntruprime::SNTRUPrimePublicKeyParameters
use bouncycastle::pqc::crypto::util::PrivateKeyFactory
use bouncycastle::pqc::crypto::util::PrivateKeyInfoFactory
use bouncycastle::pqc::jcajce::interfaces::SNTRUPrimeKey
use bouncycastle::pqc::jcajce::spec::SNTRUPrimeParameterSpec
use bouncycastle::util::Arrays
use std::io
use std::security

interface BCSNTRUPrimePrivateKey {

    public func init(keyInfo: PrivateKeyInfo) {
    this.attributes = keyInfo.getAttributes()
    this.params = (SNTRUPrimePrivateKeyParameters)PrivateKeyFactory.createKey(keyInfo)
    }

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (o instanceof BCSNTRUPrimePrivateKey)        {
            BCSNTRUPrimePrivateKey otherKey = (BCSNTRUPrimePrivateKey)o;

            return Arrays.constantTimeAreEqual(params.getEncoded(), otherKey.params.getEncoded()) {
    }
    return false
    }

    public func hashCode(): Int64 {
    return getPublicKey().hashCode()
    }

    public func getPublicKey(): BCSNTRUPrimePublicKey {
    return new BCSNTRUPrimePublicKey(new SNTRUPrimePublicKeyParameters(params.getParameters(), params.getPk()))
    }

    public func getAlgorithm(): String {
    return "NTRULPRime"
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

    public func getParameterSpec(): SNTRUPrimeParameterSpec {
    return SNTRUPrimeParameterSpec.fromName(params.getParameters().getName())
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