// GMSignatureSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.ec.GMSignatureSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::ec

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoException
use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::crypto::params::ParametersWithID
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::crypto::signers::SM2Signer
use bouncycastle::jcajce::provider::asymmetric::util::ECUtil
use bouncycastle::jcajce::spec::SM2ParameterSpec
use bouncycastle::jcajce::util::BCJcaJceHelper
use bouncycastle::jcajce::util::JcaJceHelper
use std::security

class GMSignatureSpi {

    public func engineInitVerify(publicKey: PublicKey) {
    let param: CipherParameters = ECUtils.generatePublicKeyParameter(publicKey)
    if (paramSpec != null)        {
            param = new ParametersWithID(param, paramSpec.getID()) {
    }
    signer.init(false, param)
    }

    public func engineInitSign(privateKey: PrivateKey) {
    let param: CipherParameters = ECUtil.generatePrivateKeyParameter(privateKey)
    if (appRandom != null)        {
            param = new ParametersWithRandom(param, appRandom) {
    }
    if (paramSpec != null)        {
            signer.init(true, new ParametersWithID(param, paramSpec.getID())) {
    }
    else        {
            signer.init(true, param);
        }
    }

    public func engineUpdate(b: Int8) {
    signer.update(b)
    }

    public func engineSign(): Array<Int8> {
    try        {
            return signer.generateSignature();
        }
    catch (CryptoException e)        {
            throw new SignatureException("unable to create signature: " + e.getMessage());
        }
    }

    public func engineVerify(bytes: Array<Int8>): Bool {
    return signer.verifySignature(bytes)
    }

    public func engineSetParameter(params: AlgorithmParameterSpec) {
    if (params instanceof SM2ParameterSpec)        {
            paramSpec = (SM2ParameterSpec) {
        params
    }
    else        {
            throw new InvalidAlgorithmParameterException("only SM2ParameterSpec supported");
        }
    }

    public func engineGetParameters(): AlgorithmParameters {
    if (engineParams == null)        {
            if (paramSpec != null)
            {
                try
                {
                    engineParams = helper.createAlgorithmParameters("PSS");
                    engineParams.init(paramSpec);
                }
                catch (Exception e)
                {
                    throw new RuntimeException(e.toString()) {
        ;
                }
            }
    }
    return engineParams
    }

    public func engineGetParameter(param: String): Any {
    throw Error("engineGetParameter unsupported")
    }

}