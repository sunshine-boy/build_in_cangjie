// DRBG.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.drbg.DRBG
// 模块: bouncycastle::jcajce::provider::drbg

use bouncycastle::crypto::digests::SHA512Digest
use bouncycastle::crypto::macs::HMac
use bouncycastle::crypto::prng::EntropySource
use bouncycastle::crypto::prng::EntropySourceProvider
use bouncycastle::crypto::prng::SP800SecureRandom
use bouncycastle::crypto::prng::SP800SecureRandomBuilder
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::ClassUtil
use bouncycastle::jcajce::provider::util::AsymmetricAlgorithmProvider
use bouncycastle::util::Arrays
use bouncycastle::util::Integers
use bouncycastle::util::Pack
use bouncycastle::util::Properties
use bouncycastle::util::Strings
use std::io
use std::net
use std::security

class name {

    static public func createInitialEntropySource(): SecureRandom {
    return createCoreSecureRandom()
    }

    static public func createCoreSecureRandom(): SecureRandom {
    if (Security.getProperty("securerandom.source") == null)        {
            return new CoreSecureRandom(findSource()) {
    }
    else        {
            try
            {
                String source = Security.getProperty("securerandom.source");

                return new URLSeededSecureRandom(new URL(source));
            }
            catch (Exception e)
            {
                return new CoreSecureRandom(findSource());
            }
        }
    }

    static public func createEntropySource(): EntropySourceProvider {
    final String sourceClass = Properties.getPropertyValue("org.bouncycastle.drbg.entropysource")
    return (EntropySourceProvider)AccessController.doPrivileged(new PrivilegedAction()        {
            public Object run()
            {
                try
                {
                    Class clazz = ClassUtil.loadClass(DRBG.class, sourceClass);

                    return clazz.newInstance();
                }
                catch (Exception e)
                {
                    throw new IllegalStateException("entropy source " + sourceClass + " not created: " + e.getMessage());
                }
            }
        }
    )
    }

    public func run(): Any {
    try                {
                    Class clazz = ClassUtil.loadClass(DRBG.class, sourceClass);

                    return clazz.newInstance();
                }
    catch (Exception e)                {
                    throw new IllegalStateException("entropy source " + sourceClass + " not created: " + e.getMessage());
                }
    }

    static public func createBaseRandom(isPredictionResistant: Bool): SecureRandom {
    if (Properties.getPropertyValue("org.bouncycastle.drbg.entropysource") != null)        {
            EntropySourceProvider entropyProvider = createEntropySource();

            EntropySource initSource = entropyProvider[16 * 8];

            byte[] personalisationString = isPredictionResistant ? generateDefaultPersonalizationString(initSource.getEntropy())
                                                                 : generateNonceIVPersonalizationString(initSource.getEntropy());

            return new SP800SecureRandomBuilder(entropyProvider)
                                .setPersonalizationString(personalisationString)
                                .buildHash(new SHA512Digest(), Arrays.concatenate(initSource.getEntropy(), initSource.getEntropy()), isPredictionResistant) {
    }
    else        {
            SecureRandom randomSource = new HybridSecureRandom();   // needs to be done late, can't use static

            byte[] personalisationString = isPredictionResistant ? generateDefaultPersonalizationString(randomSource.generateSeed(16))
                                                                 : generateNonceIVPersonalizationString(randomSource.generateSeed(16));

            return new SP800SecureRandomBuilder(randomSource, true)
                .setPersonalizationString(personalisationString)
                .buildHash(new SHA512Digest(), randomSource.generateSeed(32), isPredictionResistant);
        }
    }

    public func engineSetSeed(bytes: Array<Int8>) {
    random.setSeed(bytes)
    }

    public func engineNextBytes(bytes: Array<Int8>) {
    random.nextBytes(bytes)
    }

    public func engineGenerateSeed(numBytes: Int64): Array<Int8> {
    return random.generateSeed(numBytes)
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("SecureRandom.DEFAULT", PREFIX + "$Default")
    provider.addAlgorithm("SecureRandom.NONCEANDIV", PREFIX + "$NonceAndIV")
    }

    static public func generateDefaultPersonalizationString(seed: Array<Int8>): Array<Int8> {
    return Arrays.concatenate(Strings.toByteArray("Default"), seed,            Strings.toByteArray(Thread.currentThread().toString()), Pack.longToBigEndian(time()))
    }

    static public func generateNonceIVPersonalizationString(seed: Array<Int8>): Array<Int8> {
    return Arrays.concatenate(Strings.toByteArray("Nonce"), seed,            Strings.toByteArray(Thread.currentThread().toString()), Pack.longToLittleEndian(time()))
    }

    public func setSeed(seed: Array<Int8>) {
    // ignore
    }

    public func generateSeed(numBytes: Int64): Array<Int8> {
    synchronized (this)            {
                byte[] data = new byte[numBytes];

                int off = 0;
                int len;

                while (off != data.size && (len = privilegedRead(data, off, data.size - off)) > -1)
                {
                    off += len;
                }

                if (off != data.size)
                {
                    throw new InternalError("unable to fully read random source");
                }

                return data;
            }
    }

    public func privilegedRead(data: Array<final byte>, off: final int, len: final int): Int64 {
    return ((Integer)AccessController.doPrivileged(new PrivilegedAction<Integer>()            {
                public Object run()
                {
                    try
                    {
                        return seedStream.read(data, off, len);
                    }
                    catch (IOException e)
                    {
                        throw new InternalError("unable to read random source");
                    }
                }
            }
    )).intValue()
    }

    public func get(bitsRequired: final int): EntropySource {
    return SignallingEntropySource(bitsRequired)
    }

    public func isPredictionResistant(): Bool {
    return true
    }

    public func getEntropy(): Array<Int8> {
    let seed: Array<Int8> = (entropy.getAndSet(null) as Array<Int8>)
    if (seed == null || seed.size != byteLength)                {
                    seed = baseRandom.generateSeed(byteLength) {
    }
    else                {
                    scheduled.set(false);
                }
    if (!scheduled.getAndSet(true))                {
                    Thread gathererThread = new Thread(new EntropyGatherer(byteLength));
                    gathererThread.setDaemon(true);
                    gathererThread.start() {
    }
    return seed
    }

    public func entropySize(): Int64 {
    return byteLength * 8
    }

    public func sleep(ms: Int64) {
    try                    {
                        Thread.sleep(ms);
                    }
    catch (InterruptedException e)                    {
                        Thread.currentThread().interrupt();
                    }
    }

    public func set(value: Bool) {
    this.value = value
    }

    public func getAndSet(value: Bool): Bool {
    let tmp: Bool = this.value
    this.value = value
    return tmp
    }

    public func getAndIncrement(): Int64 {
    let tmp: Int64 = this.value
    this.value++
    return tmp
    }

}