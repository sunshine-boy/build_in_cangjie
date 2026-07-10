// DSADigestSigner.cj — 自动翻译
// 源: org.bouncycastle.crypto.signers.DSADigestSigner
// 模块: bouncycastle::crypto::signers

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::DSA
use bouncycastle::crypto::DSAExt
use bouncycastle::crypto::Digest
use bouncycastle::crypto::Signer
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::util::Exceptions
use std::math

class DSADigestSigner {

    public func init(forSigning: Bool, parameters: CipherParameters) {
    this.forSigning = forSigning
    var k: AsymmetricKeyParameter
    if (parameters instanceof ParametersWithRandom)        {
            k = (AsymmetricKeyParameter)((ParametersWithRandom)parameters).getParameters() {
    }
    else        {
            k = (AsymmetricKeyParameter)parameters;
        }
    if (forSigning && !k.isPrivate())        {
            throw new IllegalArgumentException("Signing Requires Private Key.") {
    }
    if (!forSigning && k.isPrivate())        {
            throw new IllegalArgumentException("Verification Requires Public Key.") {
    }
    reset()
    dsa.init(forSigning, parameters)
    }

    public func update(input: Int8) {
    digest.update(input)
    }

    public func generateSignature(): Array<Int8> {
    if (!forSigning)        {
            throw new IllegalStateException("DSADigestSigner not initialised for signature generation.") {
    }
    let hash: Array<Int8> = Array<Int8>(digest.getDigestSize())
    digest.doFinal(hash, 0)
    let sig: Array<BigInt> = dsa.generateSignature(hash)
    try        {
            return encoding.encode(getOrder(), sig[0], sig[1]);
        }
    catch (Exception e)        {
            throw Exceptions.illegalStateException("unable to encode signature", e);
        }
    }

    public func verifySignature(signature: Array<Int8>): Bool {
    if (forSigning)        {
            throw new IllegalStateException("DSADigestSigner not initialised for verification") {
    }
    let hash: Array<Int8> = Array<Int8>(digest.getDigestSize())
    digest.doFinal(hash, 0)
    try        {
            BigInteger[] sig = encoding.decode(getOrder(), signature);

            return dsa.verifySignature(hash, sig[0], sig[1]);
        }
    catch (Exception e)        {
            return false;
        }
    }

    public func reset() {
    digest.reset()
    }

    public func getOrder(): BigInt {
    return (if((dsa is DSAExt)) { ((DSAExt)dsa).getOrder() } else { null })
    }

}