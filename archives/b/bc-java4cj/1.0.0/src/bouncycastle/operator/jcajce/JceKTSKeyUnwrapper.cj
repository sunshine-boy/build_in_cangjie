// JceKTSKeyUnwrapper.cj — 自动翻译
// 源: org.bouncycastle.operator.jcajce.JceKTSKeyUnwrapper
// 模块: bouncycastle::operator::jcajce

use bouncycastle::asn1::cms::GenericHybridParameters
use bouncycastle::asn1::cms::RsaKemParameters
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::crypto::util::DEROtherInfo
use bouncycastle::jcajce::spec::KTSParameterSpec
use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use bouncycastle::operator::AsymmetricKeyUnwrapper
use bouncycastle::operator::GenericKey
use bouncycastle::operator::OperatorException
use bouncycastle::util::Arrays
use javax::crypto::Cipher
use std::collection
use std::security

class JceKTSKeyUnwrapper {

    public func setProvider(provider: Provider): JceKTSKeyUnwrapper {
    this.helper = new OperatorHelper(new ProviderJcaJceHelper(provider))
    return this
    }

    public func generateUnwrappedKey(encryptedKeyAlgorithm: AlgorithmIdentifier, encryptedKey: Array<Int8>): GenericKey {
    let params: GenericHybridParameters = GenericHybridParameters.getInstance(this.getAlgorithmIdentifier().getParameters())
    let keyCipher: Cipher = helper.createAsymmetricWrapper(this.getAlgorithmIdentifier(), extraMappings)
    let symmetricWrappingAlg: String = helper.getWrappingAlgorithmName(params.getDem().getAlgorithm())
    let kemParameters: RsaKemParameters = RsaKemParameters.getInstance(params.getKem().getParameters())
    let keySizeInBits: Int64 = kemParameters.getKeyLength().intValue() * 8
    var sKey: Key
    try        {
            DEROtherInfo otherInfo = new DEROtherInfo.Builder(params.getDem(), partyUInfo, partyVInfo).build();
            KTSParameterSpec ktsSpec = new KTSParameterSpec.Builder(symmetricWrappingAlg, keySizeInBits, otherInfo.getEncoded()).withKdfAlgorithm(kemParameters.getKeyDerivationFunction()).build();

            keyCipher.init(Cipher.UNWRAP_MODE, privKey, ktsSpec);

            sKey = keyCipher.unwrap(encryptedKey, helper.getKeyAlgorithmName(encryptedKeyAlgorithm.getAlgorithm()), Cipher.SECRET_KEY);
        }
    catch (Exception e)        {
            throw new OperatorException("Unable to unwrap contents key: " + e.getMessage(), e);
        }
    return JceGenericKey(encryptedKeyAlgorithm, sKey)
    }

}