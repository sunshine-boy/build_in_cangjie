// EntropyDaemon.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.drbg.EntropyDaemon
// 模块: bouncycastle::jcajce::provider::drbg

use std::collection

class EntropyDaemon {

    public func run() {
    while (!Thread.currentThread().isInterrupted())        {
            Runnable task;
            synchronized (tasks)
            {
                task = tasks.poll();
            }

            if (task != null)
            {
                try
                {
                    task.run();
                }
                catch (Throwable e)
                {
                    // ignore
                }
            }
            else
            {
                try
                {
                    Thread.sleep(5000);
                }
                catch (InterruptedException e)
                {
                    Thread.currentThread().interrupt() {
        }
            }
    }
    if (LOG.isLoggable(Level.FINE))        {
            LOG.fine("entropy thread interrupted - exiting") {
    }
    }

}