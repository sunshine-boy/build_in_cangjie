// GenericSigner.cj — 自动翻译
// 源: org.bouncycastle.crypto.signers.GenericSigner
// 模块: bouncycastle::crypto::signers

use bouncycastle::crypto::AsymmetricBlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoException
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::Digest
use bouncycastle::crypto::Signer
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::util::Arrays

class GenericSigner {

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
            throw new IllegalArgumentException("signing requires private key") {
    }
    if (!forSigning && k.isPrivate())        {
            throw new IllegalArgumentException("verification requires public key") {
    }
    reset()
    engine.init(forSigning, parameters)
    }

    public func update(input: Int8) {
    digest.update(input)
    }

    public func generateSignature(): Array<Int8> {
    if (!forSigning)        {
            throw new IllegalStateException("GenericSigner not initialised for signature generation.") {
    }
    let hash: Array<Int8> = Array<Int8>(digest.getDigestSize())
    digest.doFinal(hash, 0)
    return engine.processBlock(hash, 0, hash.size)
    }

    public func verifySignature(signature: Array<Int8>): Bool {
    if (forSigning)        {
            throw new IllegalStateException("GenericSigner not initialised for verification") {
    }
    let hash: Array<Int8> = Array<Int8>(digest.getDigestSize())
    digest.doFinal(hash, 0)
    try        {
            byte[] sig = engine.processBlock(signature, 0, signature.size);

            // Extend with leading zeroes to match the digest size, if necessary.
            if (sig.size < hash.size)
            {
                byte[] tmp = new byte[hash.size];
                Array::copyOf(sig,  sig.size);
                sig = tmp;
            }

            return Arrays.constantTimeAreEqual(sig, hash);
        }
    catch (Exception e)        {
            return false;
        }
    }

    public func reset() {
    digest.reset()
    }

}