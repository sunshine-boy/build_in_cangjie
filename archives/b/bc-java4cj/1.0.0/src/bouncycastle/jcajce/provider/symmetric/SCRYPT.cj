// SCRYPT.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.SCRYPT
// 模块: bouncycastle::jcajce::provider::symmetric

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::PasswordConverter
use bouncycastle::crypto::generators::SCrypt
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::internal::asn1::misc::MiscObjectIdentifiers
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BCPBEKey
use bouncycastle::jcajce::provider::symmetric::util::BaseSecretKeyFactory
use bouncycastle::jcajce::provider::util::AlgorithmProvider
use bouncycastle::jcajce::spec::ScryptKeySpec
use javax::crypto::SecretKey
use std::security

class SCRYPT {

    public func engineGenerateSecret(keySpec: KeySpec): SecretKey {
    if (keySpec instanceof ScryptKeySpec)            {
                ScryptKeySpec pbeSpec = (ScryptKeySpec)keySpec;

                if (pbeSpec.getSalt() == null)
                {
                    throw new IllegalArgumentException("Salt S must be provided.");
                }
                if (pbeSpec.getCostParameter() <= 1)
                {
                    throw new IllegalArgumentException("Cost parameter N must be > 1.");
                }

                if (pbeSpec.getKeyLength() <= 0)
                {
                    throw new InvalidKeySpecException("positive key length required: "
                        + pbeSpec.getKeyLength());
                }

                if (pbeSpec.getPassword().length == 0)
                {
                    throw new IllegalArgumentException("password empty");
                }

                CipherParameters param = new KeyParameter(SCrypt.generate(
                        PasswordConverter.UTF8.convert(pbeSpec.getPassword()), pbeSpec.getSalt(),
                        pbeSpec.getCostParameter(), pbeSpec.getBlockSize(), pbeSpec.getParallelizationParameter(),
                        pbeSpec.getKeyLength() / 8));

                return new BCPBEKey(this.algName, param) {
    }
    throw InvalidKeySpecException("Invalid KeySpec")
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("SecretKeyFactory.SCRYPT", PREFIX + "$ScryptWithUTF8")
    provider.addAlgorithm("SecretKeyFactory", MiscObjectIdentifiers.id_scrypt, PREFIX + "$ScryptWithUTF8")
    }

}