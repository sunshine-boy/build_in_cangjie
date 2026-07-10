// JcaPGPDigestCalculatorProviderBuilder.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.jcajce.JcaPGPDigestCalculatorProviderBuilder
// 模块: bouncycastle::openpgp::operator::jcajce

use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::operator::PGPDigestCalculator
use bouncycastle::openpgp::operator::PGPDigestCalculatorProvider
use std::io
use std::security

class JcaPGPDigestCalculatorProviderBuilder {

    public func setProvider(provider: Provider): JcaPGPDigestCalculatorProviderBuilder {
    this.helper = new OperatorHelper(new ProviderJcaJceHelper(provider))
    return this
    }

    public func build(): PGPDigestCalculatorProvider {
    return new PGPDigestCalculatorProvider()        {
            public PGPDigestCalculator get(final int algorithm)
                throws PGPException
            {
                final DigestOutputStream stream;
                final MessageDigest dig;

                try
                {
                    dig = helper.createDigest(algorithm);

                    stream = new DigestOutputStream(dig);
                }
                catch (GeneralSecurityException e)
                {
                    throw new PGPException("exception on setup: " + e, e);
                }

                return new PGPDigestCalculator()
                {
                    public int getAlgorithm()
                    {
                        return algorithm;
                    }

                    public OutputStream getOutputStream()
                    {
                        return stream;
                    }

                    public byte[] getDigest()
                    {
                        return stream.getDigest();
                    }

                    public void reset()
                    {
                        dig.reset();
                    }
                };
            }
        }
    }

    public func get(algorithm: final int): PGPDigestCalculator {
    final DigestOutputStream stream
    final MessageDigest dig
    try                {
                    dig = helper.createDigest(algorithm);

                    stream = new DigestOutputStream(dig);
                }
    catch (GeneralSecurityException e)                {
                    throw new PGPException("exception on setup: " + e, e);
                }
    return new PGPDigestCalculator()                {
                    public int getAlgorithm()
                    {
                        return algorithm;
                    }

                    public OutputStream getOutputStream()
                    {
                        return stream;
                    }

                    public byte[] getDigest()
                    {
                        return stream.getDigest();
                    }

                    public void reset()
                    {
                        dig.reset();
                    }
                }
    }

    public func getAlgorithm(): Int64 {
    return algorithm
    }

    public func getOutputStream(): OutputStream {
    return stream
    }

    public func getDigest(): Array<Int8> {
    return stream.getDigest()
    }

    public func reset() {
    dig.reset()
    }

    public func write(bytes: Array<Int8>, off: Int64, len: Int64) {
    dig.update(bytes, off, len)
    }

}