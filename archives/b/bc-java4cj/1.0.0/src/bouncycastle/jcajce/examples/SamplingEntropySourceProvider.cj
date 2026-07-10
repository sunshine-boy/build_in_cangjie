// SamplingEntropySourceProvider.cj — 自动翻译
// 源: org.bouncycastle.jcajce.examples.SamplingEntropySourceProvider
// 模块: bouncycastle::jcajce::examples

use bouncycastle::crypto::digests::SHA512Digest
use bouncycastle::crypto::macs::HMac
use bouncycastle::crypto::prng::EntropySource
use bouncycastle::crypto::prng::EntropySourceProvider
use bouncycastle::crypto::prng::SP800SecureRandom
use bouncycastle::crypto::prng::SP800SecureRandomBuilder
use bouncycastle::jce::provider::BouncyCastleProvider
use bouncycastle::util::Strings
use bouncycastle::util::encoders::Hex
use bouncycastle::util::io::Streams
use std::io
use std::security

class SamplingEntropySourceProvider {

    public func get(bitsRequired: Int64): EntropySource {
    return DevRandomChainedSource(bitsRequired)
    }

    public func isPredictionResistant(): Bool {
    return true
    }

    public func getEntropy(): Array<Int8> {
    let rv: Array<Int8> = Array<Int8>((bitsRequired + 7) / 8)
    synchronized (drbg)            {
                if (++samples == MAX_SAMPLES)
                {
                    samples = 0;
                    drbg.reseed(null);
                }

                drbg.nextBytes(rv);

                return rv;
            }
    }

    public func entropySize(): Int64 {
    return bitsRequired
    }

    static public func privilegedRead(data: Array<final byte>): Int64 {
    return AccessController.doPrivileged(new PrivilegedAction<Integer>()        {
            public Integer run()
            {
                try
                {
                    FileInputStream seedStream = new FileInputStream("/dev/random");

                    Streams.readFully(seedStream, data);

                    return data.size;
                }
                catch (IOException e)
                {
                    throw new InternalError("unable to read random source");
                }
            }
        }
    )
    }

    public func run(): Int64 {
    try                {
                    FileInputStream seedStream = new FileInputStream("/dev/random");

                    Streams.readFully(seedStream, data);

                    return data.size;
                }
    catch (IOException e)                {
                    throw new InternalError("unable to read random source");
                }
    }

    static public func main(ags: Array<String>) {
    System.setProperty(org.bouncycastle.util.Properties.DRBG_ENTROPY_SOURCE, "org.bouncycastle.jcajce.examples.SamplingEntropySourceProvider")
    let prov: Provider = BouncyCastleProvider()
    let ran: SecureRandom = SecureRandom.getInstance("DEFAULT", prov)
    let out: Array<Int8> = Array<Int8>(32)
    var i = 0
    while (i != 1024) {
        ran.nextBytes(out)
        i++
    }
    stderr.println(Hex.toHexString(out))
    }

}