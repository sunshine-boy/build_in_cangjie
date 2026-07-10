// JcePGPS2KCalculator.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.jcajce.JcePGPS2KCalculator
// 模块: bouncycastle::openpgp::operator::jcajce

use bouncycastle::bcpg::S2K
use bouncycastle::jcajce::spec::Argon2KeySpec
use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::operator::PGPS2KCalculator
use javax::crypto::SecretKey
use javax::crypto::SecretKeyFactory
use std::security

class JcePGPS2KCalculator {

    public func setProvider(provider: Provider): JcePGPS2KCalculator {
    this.helper = new OperatorHelper(new ProviderJcaJceHelper(provider))
    return this
    }

    public func getType(): Int64 {
    return S2K.ARGON_2
    }

    public func makeKey(passPhrase: Array<Rune>, s2k: S2K, keyLen: Int64): Array<Int8> {
    if (s2k.getType() != S2K.ARGON_2)        {
            throw new PGPException("s2k function not Argon2") {
    }
    try        {
            SecretKeyFactory factory = helper.createSecretKeyFactory("ARGON2");

            Argon2KeySpec keySpec = new Argon2KeySpec(
                Argon2KeySpec.ARGON2_id, Argon2KeySpec.ARGON2_VERSION_13,
                passPhrase, s2k.getIV(),
                s2k.getPasses(), 1 << s2k.getMemorySizeExponent(), s2k.getParallelism(),
                keyLen * 8);

            SecretKey key = factory.generateSecret(keySpec);

            return key.getEncoded();
        }
    catch (GeneralSecurityException e)        {
            throw new PGPException("unable to derive Argon2 key: " + e.getMessage(), e);
        }
    }

}