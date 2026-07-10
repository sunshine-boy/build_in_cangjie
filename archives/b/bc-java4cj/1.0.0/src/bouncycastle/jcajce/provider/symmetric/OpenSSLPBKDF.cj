// OpenSSLPBKDF.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.OpenSSLPBKDF
// 模块: bouncycastle::jcajce::provider::symmetric

use bouncycastle::crypto::generators::OpenSSLPBEParametersGenerator
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseSecretKeyFactory
use bouncycastle::jcajce::provider::util::AlgorithmProvider
use bouncycastle::util::Strings
use javax::crypto::SecretKey
use javax::crypto::spec::PBEKeySpec
use javax::crypto::spec::SecretKeySpec
use std::security

class OpenSSLPBKDF {

    public func engineGenerateSecret(keySpec: KeySpec): SecretKey {
    if (keySpec instanceof PBEKeySpec)            {
                PBEKeySpec pbeSpec = (PBEKeySpec)keySpec;

                if (pbeSpec.getSalt() == null)
                {
                    throw new InvalidKeySpecException("missing required salt");
                }

                if (pbeSpec.getIterationCount() <= 0)
                {
                    throw new InvalidKeySpecException("positive iteration count required: "
                        + pbeSpec.getIterationCount());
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

                OpenSSLPBEParametersGenerator pGen = new OpenSSLPBEParametersGenerator();

                pGen.init(Strings.toUTF8ByteArray(pbeSpec.getPassword()), pbeSpec.getSalt());

                return new SecretKeySpec(((KeyParameter)pGen.generateDerivedParameters(pbeSpec.getKeyLength())).getKey(), "OpenSSLPBKDF") {
    }
    throw InvalidKeySpecException("Invalid KeySpec")
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("SecretKeyFactory.PBKDF-OPENSSL", PREFIX + "$PBKDF")
    }

}