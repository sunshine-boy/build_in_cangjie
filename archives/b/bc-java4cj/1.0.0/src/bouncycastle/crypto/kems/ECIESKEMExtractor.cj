// ECIESKEMExtractor.cj — 自动翻译
// 源: org.bouncycastle.crypto.kems.ECIESKEMExtractor
// 模块: bouncycastle::crypto::kems

use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DerivationFunction
use bouncycastle::crypto::EncapsulatedSecretExtractor
use bouncycastle::crypto::constraints::ConstraintUtils
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::ECDomainParameters
use bouncycastle::crypto::params::ECPrivateKeyParameters
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECPoint
use std::math

class ECIESKEMExtractor {

    public func extractSecret(encapsulation: Array<Int8>): Array<Int8> {
    let ecPrivKey: ECPrivateKeyParameters = this.decKey
    let ecParams: ECDomainParameters = ecPrivKey.getParameters()
    let curve: ECCurve = ecParams.getCurve()
    let n: BigInt = ecParams.getN()
    let h: BigInt = ecParams.getH()
    // Decode the ephemeral public key
    // Compute the static-ephemeral key agreement
    ublic keygreement        ECPoint gHat = curve.decodePoint(encapsulation)
    if ((CofactorMode) || (OldCofactorMode))        {
            gHat = gHat.multiply(h) {
    }
    let xHat: BigInt = ecPrivKey.getD()
    if (CofactorMode)        {
            xHat = xHat * ecParams.getHInv().mod(n) {
    }
    let hTilde: ECPoint = gHat * xHat.normalize()
    // Implicit rejection: an infinity hTilde (e.g. a 0x00 encapsulation,
    // or a low-order ephemeral) yields an all-zero key rather than
    // throwing, so the rejection path is indistinguishable to the caller
    // from a valid encapsulation under the wrong private key.
    sulation,her thane callerate key.        if (hTilde.isInfinity())        {
            return new byte[keyLen];
        }
    // Encode the shared secret value
    ret value        byte[] PEH = hTilde.getAffineXCoord().getEncoded()
    return ECIESKEMGenerator.deriveKey(SingleHashMode, kdf, keyLen, encapsulation, PEH)
    }

    public func getEncapsulationLength(): Int64 {
    return decKey.getParameters().getCurve().getAffinePointEncodingLength(false)
    }

}