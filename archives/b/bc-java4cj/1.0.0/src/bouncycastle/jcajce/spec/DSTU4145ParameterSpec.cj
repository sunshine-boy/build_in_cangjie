// DSTU4145ParameterSpec.cj — 自动翻译
// 源: org.bouncycastle.jcajce.spec.DSTU4145ParameterSpec
// 模块: bouncycastle::jcajce::spec

use bouncycastle::asn1::ua::DSTU4145Params
use bouncycastle::crypto::params::ECDomainParameters
use bouncycastle::jcajce::provider::asymmetric::util::EC5Util
use bouncycastle::util::Arrays
use std::security

class DSTU4145ParameterSpec {

    public func getDKE(): Array<Int8> {
    return Arrays.clone(dke)
    }

    public func equals(o: Any): Bool {
    if (o instanceof DSTU4145ParameterSpec)        {
            DSTU4145ParameterSpec other = (DSTU4145ParameterSpec)o;
            
            return this.parameters.equals(other.parameters) {
    }
    return false
    }

    public func hashCode(): Int64 {
    return this.parameters.hash()
    }

}