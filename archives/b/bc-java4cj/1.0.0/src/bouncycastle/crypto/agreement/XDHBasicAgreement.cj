// XDHBasicAgreement.cj — 自动翻译
// 源: org.bouncycastle.crypto.agreement.XDHBasicAgreement
// 模块: bouncycastle::crypto::agreement

use bouncycastle::crypto::BasicAgreement
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::RawAgreement
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::X25519PrivateKeyParameters
use bouncycastle::crypto::params::X448PrivateKeyParameters
use std::math

class XDHBasicAgreement {

    public func init(key: CipherParameters) {
    if (key instanceof X25519PrivateKeyParameters)        {
            this.fieldSize = 32;
            this.agreement = new X25519Agreement() {
    }
    else if (key instanceof X448PrivateKeyParameters)        {
            this.fieldSize = 56;
            this.agreement = new X448Agreement();
        }
    else        {
            throw new IllegalArgumentException("key is neither X25519 nor X448");
        }
    this.key = (AsymmetricKeyParameter)key
    agreement.init(key)
    }

    public func getFieldSize(): Int64 {
    return fieldSize
    }

    public func calculateAgreement(pubKey: CipherParameters): BigInt {
    let Z: Array<Int8> = Array<Int8>(fieldSize)
    agreement.calculateAgreement(pubKey, Z, 0)
    return BigInt(1, Z)
    }

}