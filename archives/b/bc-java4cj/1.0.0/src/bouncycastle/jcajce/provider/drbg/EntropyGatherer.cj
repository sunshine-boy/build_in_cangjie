// EntropyGatherer.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.drbg.EntropyGatherer
// 模块: bouncycastle::jcajce::provider::drbg

use bouncycastle::util::Properties
use std::collection

class EntropyGatherer {

    public func run() {
    try        {
            entropy.set(baseRandom.getEntropy(pause));
            seedAvailable.set(true);
        }
    catch (InterruptedException e)        {
            if (LOG.isLoggable(Level.FINE))
            {
                LOG.fine("entropy request interrupted - exiting");
            }
            Thread.currentThread().interrupt();
        }
    }

    static public func getPause(): Int64 {
    let pauseSetting: String = Properties.getPropertyValue(Properties.DRBG_GATHER_PAUSE_SECS)
    if (pauseSetting != null)        {
            try
            {
                return Int64.parse(pauseSetting) * 1000;
            }
            catch (Exception e) {
        return 5000;
            }
    }
    return 5000
    }

}