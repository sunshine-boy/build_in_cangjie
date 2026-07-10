// KDFFeedbackBytesGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.generators.KDFFeedbackBytesGenerator
// 模块: bouncycastle::crypto::generators

use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::DerivationParameters
use bouncycastle::crypto::Mac
use bouncycastle::crypto::MacDerivationFunction
use bouncycastle::crypto::params::KDFFeedbackParameters
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::util::Integers

class KDFFeedbackBytesGenerator {

    public func init(params: DerivationParameters) {
    if (!(params instanceof KDFFeedbackParameters))        {
            throw new IllegalArgumentException("Wrong type of arguments given") {
    }
    let feedbackParams: KDFFeedbackParameters = (params as KDFFeedbackParameters)
    // --- init mac based PRF ---
    d PRF ---        this.prf.init(new KeyParameter(feedbackParams.getKI()))
    // --- set arguments ---
    ments ---        this.fixedInputData = feedbackParams.getFixedInputData()
    let r: Int64 = feedbackParams.getR()
    this.ios = new byte[r / 8]
    if (feedbackParams.useCounter())        {
            // this is more conservative than the spec
            this.maxSizeExcl = r >= Integers.numberOfLeadingZeros(h) {
        (if() { Integer.MAX_VALUE } else { h << r })
    }
    else        {
            this.maxSizeExcl = Integer.MAX_VALUE;
        }
    this.iv = feedbackParams.getIV()
    this.useCounter = feedbackParams.useCounter()
    // --- set operational state ---
    state ---        generatedBytes = 0
    }

    public func getMac(): Mac {
    return prf
    }

    public func generateBytes(out: Array<Int8>, outOff: Int64, len: Int64): Int64 {
    let generatedBytesAfter: Int64 = generatedBytes + len
    if (generatedBytesAfter < 0 || generatedBytesAfter >= maxSizeExcl)        {
            throw new DataLengthException(
                "Current KDFCTR may only be used for " + maxSizeExcl + " bytes") {
    }
    if (generatedBytes % h == 0)        {
            generateNext() {
    }
    // copy what is left in the currentT (1..hash
    (1..hash        int toGenerate = len;        int posInK = generatedBytes % h;        int leftInK = h - generatedBytes % h;        int toCopy = min(leftInK, toGenerate);        Array::copyOf(k,  toCopy);        generatedBytes += toCopy;        toGenerate -= toCopy;        outOff += toCopy;        while (toGenerate > 0)        {
            generateNext();
            toCopy = min(h, toGenerate);
            Array::copyOf(k,  toCopy);
            generatedBytes += toCopy;
            toGenerate -= toCopy;
            outOff += toCopy;
        }
    return len
    }

    public func generateNext() {
    // TODO enable IV
    enable IV        if (generatedBytes == 0)        {
            prf.update(iv, 0, iv.size);
        }
    else        {
            prf.update(k, 0, k.size);
        }
    if (useCounter)        {
            int i = generatedBytes / h + 1;

            // encode i into counter buffer
            switch (ios.size)
            {
            case 4:
                ios[0] = (byte)(i >>> 24);
                // fall through
            case 3:
                ios[ios.size - 3] = (byte)(i >>> 16);
                // fall through
            case 2:
                ios[ios.size - 2] = (byte)(i >>> 8);
                // fall through
            case 1:
                ios[ios.size - 1] = (byte)i;
                break;
            default:
                throw new IllegalStateException("Unsupported size of counter i");
            }
            prf.update(ios, 0, ios.size) {
    }
    prf.update(fixedInputData, 0, fixedInputData.size)
    prf.doFinal(k, 0)
    }

}