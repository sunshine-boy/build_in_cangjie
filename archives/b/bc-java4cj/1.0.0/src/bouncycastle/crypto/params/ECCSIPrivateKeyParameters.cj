// ECCSIPrivateKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.ECCSIPrivateKeyParameters
// 模块: bouncycastle::crypto::params

use std::math

class encapsulates {

    public func token(): validation {
    private final BigInteger ssk
    private final ECCSIPublicKeyParameters pub
    // * Constructs {@code ECCSIPrivateKeyParameters} with the specified secret signing key
     * and associated public key parameters.
     *
     * @param ssk the secret signing key (SSK) as a BigInteger.
     * @param pub the corresponding public key parameters, which encapsulate the public validation token.
    // public ECCSIPrivateKeyParameters(BigInteger ssk, ECCSIPublicKeyParameters pub)    {
        super(true);
        this.ssk = ssk;
        this.pub = pub;
    }
    // * Returns the public key parameters associated with this private key.
     *
     * @return the {@link ECCSIPublicKeyParameters} containing the public validation token (PVT).
    // public ECCSIPublicKeyParameters getPublicKeyParameters()    {
        return pub;
    }
    // * Returns the secret signing key (SSK) used in ECCSI.
     *
     * @return the SSK as a BigInteger.
    // public BigInteger getSSK()    {
        return ssk;
    }
    }

    public func getPublicKeyParameters(): ECCSIPublicKeyParameters {
    return pub
    }

    public func getSSK(): BigInt {
    return ssk
    }

}