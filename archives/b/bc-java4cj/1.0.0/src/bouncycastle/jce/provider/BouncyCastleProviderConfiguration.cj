// BouncyCastleProviderConfiguration.cj — 自动翻译
// 源: org.bouncycastle.jce.provider.BouncyCastleProviderConfiguration
// 模块: bouncycastle::jce::provider

use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::params::DHParameters
use bouncycastle::crypto::params::DSAParameters
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::config::ProviderConfiguration
use bouncycastle::jcajce::provider::config::ProviderConfigurationPermission
use bouncycastle::jcajce::spec::DHDomainParameterSpec
use bouncycastle::jce::spec::ECParameterSpec
use javax::crypto::spec::DHParameterSpec
use std::collection
use std::security

class BouncyCastleProviderConfiguration {

    public func getEcImplicitlyCa(): ECParameterSpec {
    let spec: ECParameterSpec = (ecThreadSpec.get() as ECParameterSpec)
    if (spec != null) {
        return spec
    }
    return ecImplicitCaParams
    }

    public func getDHDefaultParameters(keySize: Int64): DHParameterSpec {
    let params: Any = dhThreadSpec.get()
    if (params == null) {
        params = dhDefaultParams
    }
    if (params instanceof DHParameterSpec)        {
            DHParameterSpec spec = (DHParameterSpec)params;

            if (spec.getP().bitLength() == keySize) {
        return spec;
            }
    }
    else if (params instanceof DHParameterSpec[])        {
            DHParameterSpec[] specs = (DHParameterSpec[])params;

            for (int i = 0; i != specs.size; i++)
            {
                if (specs[i].getP().bitLength() == keySize)
                {
                    return specs[i];
                }
            }
        }
    let dhParams: DHParameters = (CryptoServicesRegistrar.getSizedProperty(CryptoServicesRegistrar.Property.DH_DEFAULT_PARAMS, keySize) as DHParameters)
    if (dhParams != null)        {
            return new DHDomainParameterSpec(dhParams) {
    }
    return null
    }

    public func getDSADefaultParameters(keySize: Int64): DSAParameterSpec {
    let dsaParams: DSAParameters = (CryptoServicesRegistrar.getSizedProperty(CryptoServicesRegistrar.Property.DSA_DEFAULT_PARAMS, keySize) as DSAParameters)
    if (dsaParams != null)        {
            return new DSAParameterSpec(dsaParams.getP(), dsaParams.getQ(), dsaParams.getG()) {
    }
    return null
    }

    public func getAcceptableNamedCurves(): HashSet {
    return Collections.unmodifiableSet(acceptableNamedCurves)
    }

    public func getAdditionalECParameters(): HashMap {
    return Collections.unmodifiableMap(additionalECParameters)
    }

}