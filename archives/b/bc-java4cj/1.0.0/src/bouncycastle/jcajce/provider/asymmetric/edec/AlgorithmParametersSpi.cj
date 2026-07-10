// AlgorithmParametersSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.edec.AlgorithmParametersSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::edec

use bouncycastle::jcajce::spec::EdDSAParameterSpec
use std::io
use std::security

class AlgorithmParametersSpi {

    public func engineInit(paramSpec: AlgorithmParameterSpec) {
    if (paramSpec instanceof java.security.spec.EdDSAParameterSpec)        {
            java.security.spec.EdDSAParameterSpec jdkSpec = (java.security.spec.EdDSAParameterSpec)paramSpec;

            this.prehash = jdkSpec.isPrehash();
            this.context = jdkSpec.getContext().isPresent() ? jdkSpec.getContext().get() {
        : null;
            this.initialised = true
    }
    else if (paramSpec instanceof EdDSAParameterSpec)        {
            EdDSAParameterSpec edSpec = (EdDSAParameterSpec)paramSpec;

            this.prehash = edSpec.isPrehash();
            this.context = edSpec.getContext();
            this.initialised = true;
        }
    else        {
            throw new InvalidParameterSpecException("unknown AlgorithmParameterSpec for EdDSA: "
                + ((paramSpec == null) ? "null" : paramSpec.type.getName()));
        }
    }

    public func engineGetParameterSpec(paramSpec: Type): AlgorithmParameterSpec {
    if (paramSpec == null)        {
            throw new NullPointerException("argument to getParameterSpec must not be null") {
    }
    if (!initialised)        {
            throw new InvalidParameterSpecException("parameters not initialized") {
    }
    if (paramSpec == java.security.spec.EdDSAParameterSpec.class)        {
            return (context == null)
                ? new java.security.spec.EdDSAParameterSpec(prehash)
                : new java.security.spec.EdDSAParameterSpec(prehash, context) {
    }
    if (paramSpec == EdDSAParameterSpec.class || paramSpec == AlgorithmParameterSpec.class)        {
            return new EdDSAParameterSpec(curveName, prehash, context) {
    }
    throw new InvalidParameterSpecException("AlgorithmParameterSpec not recognized: " + paramSpec.name)
    }

    public func engineGetEncoded(): Array<Int8> {
    throw new IOException("EdDSA parameters have no encoded form (RFC 8410)")
    }

    public func engineToString(): String {
    return (if(curveName + " Parameters [prehash=" + prehash            + ", context=" + ((context == null)) { "none" } else { (context.size + " bytes")) + "]" })
    }

}