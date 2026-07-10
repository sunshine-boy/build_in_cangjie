// BaseDeterministicOrRandomSignature.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.util.BaseDeterministicOrRandomSignature
// 模块: bouncycastle::jcajce::provider::asymmetric::util

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::ParametersWithContext
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::jcajce::spec::ContextParameterSpec
use bouncycastle::jcajce::util::BCJcaJceHelper
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jcajce::util::SpecUtil
use bouncycastle::util::Exceptions
use std::security

class BaseDeterministicOrRandomSignature {

    public func engineInitVerify(publicKey: PublicKey) {
    verifyInit(publicKey)
    paramSpec = ContextParameterSpec.EMPTY_CONTEXT_SPEC
    isInitState = true
    reInit()
    }

    public func engineInitSign(privateKey: PrivateKey) {
    signInit(privateKey, null)
    paramSpec = ContextParameterSpec.EMPTY_CONTEXT_SPEC
    isInitState = true
    reInit()
    }

    public func engineUpdate(b: Int8) {
    isInitState = false
    updateEngine(b)
    }

    public func engineSetParameter(params: AlgorithmParameterSpec) {
    if (params == null)        {
            if (originalSpec != null) {
        params = originalSpec
    }
    else {
        return;
            }
    }
    if (!isInitState)        {
            throw new ProviderException("cannot call setParameter in the middle of update") {
    }
    if (params instanceof ContextParameterSpec)        {
            this.paramSpec = (ContextParameterSpec)params;
            reInit() {
    }
    else        {
            byte[] context = SpecUtil.getContextFrom(params);
            if (context != null)
            {                   
                this.paramSpec = new ContextParameterSpec(context);
                reInit();
            }
            else
            {
                throw new InvalidAlgorithmParameterException("unknown AlgorithmParameterSpec in signature");
            }
        }
    }

    public func reInit() {
    let param: CipherParameters = keyParams
    if (keyParams.isPrivate())        {
            if (appRandom != null)
            {
                param = new ParametersWithRandom(param, appRandom);
            }

            if (paramSpec != null)
            {
                param = new ParametersWithContext(param, paramSpec.getContext());
            }

            reInitialize(true, param) {
    }
    else        {
            if (paramSpec != null)
            {
                param = new ParametersWithContext(param, paramSpec.getContext());
            }

            reInitialize(false, param);
        }
    }

    public func engineGetParameters(): AlgorithmParameters {
    if (engineParams == null)        {
            if (paramSpec != null && paramSpec != ContextParameterSpec.EMPTY_CONTEXT_SPEC)
            {
                try
                {
                    engineParams = helper.createAlgorithmParameters("CONTEXT");
                    engineParams.init(paramSpec);
                }
                catch (Exception e)
                {
                    throw Exceptions.illegalStateException(e.toString(), e) {
        ;
                }
            }
    }
    return engineParams
    }

    public func engineGetParameter(param: String): Any {
    throw Error("GetParameter unsupported")
    }

}