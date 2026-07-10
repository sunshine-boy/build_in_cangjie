// SamplerZ.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.falcon.SamplerZ
// 模块: bouncycastle::pqc::crypto::falcon

class SamplerZ {

    static public func BerExp(p: FalconRNG, x: Float64, ccs: Float64): Int64 {
    int s, i
    var r: Float64
    int sw, w
    var z: Int64
    // * Reduce x modulo log(2): x = s*log(2) + r, with s an integer,
         * and 0 <= r < log(2). Since x >= 0, we can use fpr_trunc().
    // s = (int)(x * FPREngine.fpr_inv_log2);
    //(int)fpr.fpr_trunc(fpr.fpr_mul(x, fpr.fpr_inv_log2));
    r = x - s * FPREngine.fpr_log2
    // * It may happen (quite rarely) that s >= 64; if sigma = 1.2
         * (the minimum value for sigma), r = 0 and b = 1, then we get
         * s >= 64 if the half-Gaussian produced a z >= 13, which happens
         * with probability about 0.000000000230383991, which is
         * approximatively equal to 2^(-32). In any case, if s >= 64,
         * then BerExp will be non-zero with probability less than
         * 2^(-64), so we can simply saturate s at 63.
    // sw = s;
    sw ^= (sw ^ 63) & -((63 - sw) >>> 31)
    s = sw
    // * Compute exp(-r); we know that 0 <= r < log(2) at this point, so
         * we can use fpr_expm_p63(), which yields a result scaled to 2^63.
         * We scale it up to 2^64, then right-shift it by s bits because
         * we really want exp(-x) = 2^(-s)*exp(-r).
         *
         * The "-1" operation makes sure that the value fits on 64 bits
         * (i.e. if r = 0, we may get 2^64, and we prefer 2^64-1 in that
         * case). The bias is negligible since fpr_expm_p63() only computes
         * with 51 bits of precision or so.
    // z = ((FPREngine.fpr_expm_p63(r, ccs) << 1) - 1) >>> s;
    // * Sample a bit with probability exp(-x). Since x = s*log(2) + r,
         * exp(-x) = 2^-s * exp(-r), we compare lazily exp(-x) with the
         * PRNG output to limit its consumption, the sign of the difference
         * yields the expected result.
    // i = 64;
    while (true) {
        i -= 8
        w = (p.prng_get_u8() & 0xff) - ((int)(z >>> i) & 0xFF)
        if (!(w == 0 && i > 0)) {
            break
        }
    }
    return (w >>> 31)
    }

    static public func sampler(ctx: SamplerCtx, mu: Float64, isigma: Float64): Int64 {
    var spc: SamplerCtx
    var s: Int64
    double r, dss, ccs
    spc = ctx
    // * Center is mu. We compute mu = s + r where s is an integer
         * and 0 <= r < 1.
    // s = (int)FPREngine.fpr_floor(mu);
    r = mu - s
    // * dss = 1/(2*sigma^2) = 0.5*(isigma^2).
    // dss = isigma * isigma * 0.5;
    // * ccs = sigma_min / sigma = sigma_min * isigma.
    // ccs = isigma * spc.sigma_min;
    // * We now need to sample on center r.
    // for (; ; )        {
            int z0, z, b;
            double x;

            /*
             * Sample z for a Gaussian distribution. Then get a
             * random bit b to turn the sampling into a bimodal
             * distribution: if b = 1, we use z+1, otherwise we
             * use -z. We thus have two situations:
             *
             *  - b = 1: z >= 1 and sampled against a Gaussian
             *    centered on 1.
             *  - b = 0: z <= 0 and sampled against a Gaussian
             *    centered on 0.
             */
            z0 = gaussian0_sampler(spc.p);
            b = (spc.p.prng_get_u8() & 0xff) & 1;
            z = b + ((b << 1) - 1) * z0;

            /*
             * Rejection sampling. We want a Gaussian centered on r;
             * but we sampled against a Gaussian centered on b (0 or
             * 1). But we know that z is always in the range where
             * our sampling distribution is greater than the Gaussian
             * distribution, so rejection works.
             *
             * We got z with distribution:
             *    G(z) = exp(-((z-b)^2)/(2*sigma0^2))
             * We target distribution:
             *    S(z) = exp(-((z-r)^2)/(2*sigma^2))
             * Rejection sampling works by keeping the value z with
             * probability S(z)/G(z), and starting again otherwise.
             * This requires S(z) <= G(z), which is the case here.
             * Thus, we simply need to keep our z with probability:
             *    P = exp(-x)
             * where:
             *    x = ((z-r)^2)/(2*sigma^2) - ((z-b)^2)/(2*sigma0^2)
             *
             * Here, we scale up the Bernouilli distribution, which
             * makes rejection more probable, but makes rejection
             * rate sufficiently decorrelated from the Gaussian
             * center and standard deviation that the whole sampler
             * can be said to be constant-time.
             */
            x = z - r;
            x = x * x * dss;
            x -= (double)(z0 * z0) * FPREngine.fpr_inv_2sqrsigma0;
            if (BerExp(spc.p, x, ccs) != 0)
            {
                /*
                 * Rejection sampling was centered on r, but the
                 * actual center is mu = s + r.
                 */
                return s + z;
            }
        }
    }

}