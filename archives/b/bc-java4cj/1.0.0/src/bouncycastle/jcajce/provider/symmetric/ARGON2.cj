// ARGON2.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.ARGON2
// 模块: bouncycastle::jcajce::provider::symmetric

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::generators::Argon2BytesGenerator
use bouncycastle::crypto::params::Argon2Parameters
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BCPBEKey
use bouncycastle::jcajce::provider::symmetric::util::BaseSecretKeyFactory
use bouncycastle::jcajce::provider::util::AlgorithmProvider
use bouncycastle::jcajce::spec::Argon2KeySpec
use javax::crypto::SecretKey
use std::security

class ARGON2 {

    public func engineGenerateSecret(keySpec: KeySpec): SecretKey {
    if (keySpec instanceof Argon2KeySpec)            {
                Argon2KeySpec argonSpec = (Argon2KeySpec)keySpec;

                if (argonSpec.getSalt() == null)
                {
                    throw new IllegalArgumentException("Salt S must be provided.");
                }
                if (argonSpec.getKeyLength() <= 0)
                {
                    throw new InvalidKeySpecException("positive key length required: "
                        + argonSpec.getKeyLength());
                }
                if (argonSpec.getPassword() == null || argonSpec.getPassword().length == 0)
                {
                    throw new IllegalArgumentException("password empty");
                }

                Argon2Parameters.Builder builder = new Argon2Parameters.Builder(argonSpec.getType())
                    .withVersion(argonSpec.getVersion())
                    .withSalt(argonSpec.getSalt())
                    .withIterations(argonSpec.getIterations())
                    .withMemoryAsKB(argonSpec.getMemory())
                    .withParallelism(argonSpec.getParallelism());

                if (argonSpec.getSecret() != null)
                {
                    builder.withSecret(argonSpec.getSecret());
                }
                if (argonSpec.getAdditional() != null)
                {
                    builder.withAdditional(argonSpec.getAdditional());
                }

                Argon2BytesGenerator gen = new Argon2BytesGenerator();

                gen.init(builder.build());

                byte[] keyBytes = new byte[argonSpec.getKeyLength() / 8];

                gen.generateBytes(argonSpec.getPassword(), keyBytes);

                CipherParameters param = new KeyParameter(keyBytes);

                return new BCPBEKey(this.algName, param) {
    }
    throw InvalidKeySpecException("Invalid KeySpec")
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("SecretKeyFactory.ARGON2", PREFIX + "$Argon2")
    }

}