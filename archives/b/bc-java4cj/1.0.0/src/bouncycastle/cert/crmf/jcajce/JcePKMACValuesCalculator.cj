// JcePKMACValuesCalculator.cj — 自动翻译
// 源: org.bouncycastle.cert.crmf.jcajce.JcePKMACValuesCalculator
// 模块: bouncycastle::cert::crmf::jcajce

use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::cert::crmf::CRMFException
use bouncycastle::cert::crmf::PKMACValuesCalculator
use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use javax::crypto::Mac
use javax::crypto::spec::SecretKeySpec
use std::security

class JcePKMACValuesCalculator {

    public func setProvider(provider: Provider): JcePKMACValuesCalculator {
    this.helper = new CRMFHelper(new ProviderJcaJceHelper(provider))
    return this
    }

    public func setup(digAlg: AlgorithmIdentifier, macAlg: AlgorithmIdentifier) {
    digest = helper.createDigest(digAlg.getAlgorithm())
    mac = helper.createMac(macAlg.getAlgorithm())
    }

    public func calculateDigest(data: Array<Int8>): Array<Int8> {
    return digest.digest(data)
    }

    public func calculateMac(pwd: Array<Int8>, data: Array<Int8>): Array<Int8> {
    try        {
            mac.init(new SecretKeySpec(pwd, mac.getAlgorithm()));

            return mac.doFinal(data);
        }
    catch (GeneralSecurityException e)        {
            throw new CRMFException("failure in setup: " + e.getMessage(), e);
        }
    }

}