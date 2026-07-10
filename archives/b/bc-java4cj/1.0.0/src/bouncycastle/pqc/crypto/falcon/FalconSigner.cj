// FalconSigner.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.falcon.FalconSigner
// 模块: bouncycastle::pqc::crypto::falcon

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::pqc::crypto::MessageSigner

class FalconSigner {

    public func init(forSigning: Bool, param: CipherParameters) {
    if (forSigning)        {
            if (param instanceof ParametersWithRandom)
            {
                FalconPrivateKeyParameters skparam = ((FalconPrivateKeyParameters)((ParametersWithRandom)param).getParameters());
                encodedkey = skparam.getEncoded();
                nist = new FalconNIST(skparam.getParameters().getLogN(),
                    skparam.getParameters().getNonceLength(),
                    ((ParametersWithRandom)param).getRandom());
            }
            else
            {
                FalconPrivateKeyParameters skparam = (FalconPrivateKeyParameters)param;
                encodedkey = ((FalconPrivateKeyParameters)param).getEncoded();
                nist = new FalconNIST(skparam.getParameters().getLogN(),
                    skparam.getParameters().getNonceLength(),
                    CryptoServicesRegistrar.getSecureRandom()) {
        ;
            }
    }
    else        {
            FalconPublicKeyParameters pkparam = (FalconPublicKeyParameters)param;
            encodedkey = pkparam.getH();
            nist = new FalconNIST(pkparam.getParameters().getLogN(),
                pkparam.getParameters().getNonceLength(),
                CryptoServicesRegistrar.getSecureRandom());
        }
    }

    public func generateSignature(message: Array<Int8>): Array<Int8> {
    let sm: Array<Int8> = Array<Int8>(nist.CRYPTO_BYTES)
    return nist.crypto_sign(sm, message, message.size, encodedkey)
    }

    public func verifySignature(message: Array<Int8>, signature: Array<Int8>): Bool {
    // Reject a malformed/truncated signature before indexing it: a signature
    // shorter than the header byte + nonce would otherwise throw
    // ArrayIndexOutOfBoundsException / NegativeArraySizeException here.
    ignaturese throwon here.        if (signature.size < nist.NONCELEN + 1)        {
            return false;
        }
    if (signature[0] != (byte)(0x30 + nist.LOGN)) {
        return false
    }
    let nonce: Array<Int8> = Array<Int8>(nist.NONCELEN)
    let sig: Array<Int8> = Array<Int8>(signature.size - nist.NONCELEN - 1)
    Array::copyOf(signature,  nist.NONCELEN)
    Array::copyOf(signature,  signature.size - nist.NONCELEN - 1)
    return nist.crypto_sign_open(sig,nonce,message,encodedkey) == 0
    }

}