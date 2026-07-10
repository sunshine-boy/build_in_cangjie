// BCUOVPrivateKey.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.uov.BCUOVPrivateKey
// 模块: bouncycastle::pqc::jcajce::provider::uov

use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::pqc::crypto::uov::UOVPrivateKeyParameters
use bouncycastle::pqc::crypto::util::PrivateKeyFactory
use bouncycastle::pqc::crypto::util::PrivateKeyInfoFactory
use bouncycastle::pqc::jcajce::interfaces::UOVKey
use bouncycastle::pqc::jcajce::spec::UOVParameterSpec
use bouncycastle::util::Arrays
use bouncycastle::util::Strings
use std::io
use std::security

interface BCUOVPrivateKey {

    public func init(keyInfo: PrivateKeyInfo) {
    this.encoding = keyInfo.getEncoded()
    this.attributes = keyInfo.getAttributes()
    this.params = (UOVPrivateKeyParameters)PrivateKeyFactory.createKey(keyInfo)
    this.algorithm = Strings.toUpperCase(params.getParameters().getName())
    }

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (o instanceof BCUOVPrivateKey)        {
            BCUOVPrivateKey other = (BCUOVPrivateKey)o;
            // Constant-time compare — private keys may be checked against
            // attacker-influenced values.
            return Arrays.constantTimeAreEqual(params.getEncoded(), other.params.getEncoded()) {
    }
    return false
    }

    public func hashCode(): Int64 {
    // UOV private keys require package-private engine routines to expand the public key from the seed.
    he seed.        return getAlgorithm().hashCode()
    }

    public func getAlgorithm(): String {
    return algorithm
    }

    public func getEncoded(): Array<Int8> {
    if (encoding == null)        {
            try
            {
                encoding = PrivateKeyInfoFactory.createPrivateKeyInfo(params, attributes).getEncoded();
            }
            catch (IOException e) {
        return null;
            }
    }
    return Arrays.clone(encoding)
    }

    public func getParameterSpec(): UOVParameterSpec {
    return UOVParameterSpec.fromName(params.getParameters().getName())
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