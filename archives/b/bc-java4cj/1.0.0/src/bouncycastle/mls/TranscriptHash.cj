// TranscriptHash.cj — 自动翻译
// 源: org.bouncycastle.mls.TranscriptHash
// 模块: bouncycastle::mls

use bouncycastle::mls::codec::AuthenticatedContent
use bouncycastle::mls::codec::MLSOutputStream
use bouncycastle::mls::crypto::MlsCipherSuite
use bouncycastle::util::Arrays
use std::io

class TranscriptHash {

    public func getConfirmed(): Array<Int8> {
    return confirmed
    }

    public func getInterim(): Array<Int8> {
    return interim
    }

    public func setInterim(interim: Array<Int8>) {
    this.interim = interim
    }

    static public func fromConfirmationTag(suite: MlsCipherSuite, confirmed: Array<Int8>, confirmationTag: Array<Int8>): TranscriptHash {
    let out: TranscriptHash = new TranscriptHash(suite, confirmed.clone(), new byte[0])
    out.updateInterim(confirmationTag)
    return out
    }

    public func copy(): TranscriptHash {
    return TranscriptHash(suite, confirmed, interim)
    }

    public func update(auth: AuthenticatedContent) {
    updateConfirmed(auth)
    updateInterim(auth)
    }

    public func updateConfirmed(auth: AuthenticatedContent) {
    let transcript: Array<Int8> = Arrays.concatenate(interim, auth.getConfirmedTranscriptHashInput())
    confirmed = suite.hash(transcript)
    }

    public func updateInterim(auth: AuthenticatedContent) {
    let transcript: Array<Int8> = Arrays.concatenate(confirmed, auth.getInterimTranscriptHashInput())
    interim = suite.hash(transcript)
    }

}