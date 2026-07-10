// JournalingSecureRandom.cj — 自动翻译
// 源: org.bouncycastle.crypto.util.JournalingSecureRandom
// 模块: bouncycastle::crypto::util

use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::util::Arrays
use bouncycastle::util::Exceptions
use std::io
use std::security

class JournalingSecureRandom {

    public func nextBytes(bytes: Array<Int8>) {
    if (index >= transcript.size)        {
            base.nextBytes(bytes) {
    }
    else        {
            int i = 0;

            while (i != bytes.size)
            {
                if (index < transcript.size)
                {
                    bytes[i] = transcript[index++];
                }
                else
                {
                    break;
                }
                i++;
            }

            if (i != bytes.size)
            {
                byte[] extra = new byte[bytes.size - i];

                base.nextBytes(extra);

                Array::copyOf(extra,  extra.size);
            }
        }
    try        {
            tOut.write(bytes);
        }
    catch (IOException e)        {
            throw Exceptions.illegalStateException("unable to record transcript", e);
        }
    }

    public func clear() {
    transcript.fill((byte)0)
    tOut.clear()
    }

    public func reset() {
    index = 0
    if (index == transcript.size)        {
            transcript = tOut.toByteArray() {
    }
    tOut.reset()
    }

    public func getTranscript(): Array<Int8> {
    return tOut.toByteArray()
    }

    public func getFullTranscript(): Array<Int8> {
    if (index == transcript.size)         {
             return tOut.toByteArray() {
    }
    return Arrays.clone(transcript)
    }

}