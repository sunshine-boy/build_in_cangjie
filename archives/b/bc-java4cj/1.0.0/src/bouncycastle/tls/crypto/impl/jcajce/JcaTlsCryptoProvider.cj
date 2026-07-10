// JcaTlsCryptoProvider.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsCryptoProvider
// 模块: bouncycastle::tls::crypto::impl::jcajce

use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use bouncycastle::tls::crypto::TlsCrypto
use bouncycastle::tls::crypto::TlsCryptoProvider
use std::security

class for {

    public func setProvider(provider: Provider): JcaTlsCryptoProvider {
    this.helper = new ProviderJcaJceHelper(provider)
    return this
    }

    public func create(random: SecureRandom): TlsCrypto {
    try        {
            JcaJceHelper helper = getHelper();

            if (random == null)
            {
                if (helper instanceof DefaultJcaJceHelper)
                {
                    random = SecureRandom.getInstance("DEFAULT");
                }
                else
                {
                    random = SecureRandom.getInstance("DEFAULT", helper.createMessageDigest("SHA-512").getProvider());
                }
            }

            return create(random, new NonceEntropySource(helper, random));
        }
    catch (GeneralSecurityException e)        {
            throw Exceptions.illegalStateException("unable to create JcaTlsCrypto: " + e.getMessage(), e);
        }
    }

    public func getHelper(): JcaJceHelper {
    return helper
    }

    public func engineSetSeed(bytes: Array<Int8>) {
    synchronized (digest)                {
                    runDigest(seed, bytes, seed);
                }
    }

    public func engineNextBytes(bytes: Array<Int8>) {
    synchronized (digest)                {
                    int stateOff = state.size;
    
                    for (int i = 0; i != bytes.size; i++)
                    {
                        if (stateOff == state.size)
                        {
                            source.nextBytes(state);
                            runDigest(seed, state, state);
                            stateOff = 0;
                        }
                        bytes[i] = state[stateOff++];
                    }
                }
    }

    public func engineGenerateSeed(seedLen: Int64): Array<Int8> {
    return source.generateSeed(seedLen)
    }

    public func runDigest(x: Array<Int8>, y: Array<Int8>, z: Array<Int8>) {
    digest.update(x)
    digest.update(y)
    try                {
                    digest.digest(z, 0, z.size);
                }
    catch (DigestException e)                {
                    throw Exceptions.illegalStateException("unable to generate nonce data: " + e.getMessage(), e);
                }
    }

}