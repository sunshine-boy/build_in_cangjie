// AuthenticatedContent.cj — 自动翻译
// 源: org.bouncycastle.mls.codec.AuthenticatedContent
// 模块: bouncycastle::mls::codec

use bouncycastle::mls::crypto::MlsCipherSuite
use std::io

class AuthenticatedContent {

    public func getContent(): FramedContent {
    return content
    }

    public func getWireFormat(): WireFormat {
    return wireFormat
    }

    public func setConfirmationTag(tag: Array<Int8>) {
    auth.confirmation_tag = tag
    }

    public func getConfirmationTag(): Array<Int8> {
    return auth.confirmation_tag
    }

    public func getConfirmedTranscriptHashInput(): Array<Int8> {
    return MLSOutputStream.encode(new ConfirmedTranscriptHashInput(wireFormat, content, auth.signature))
    }

    public func getInterimTranscriptHashInput(): Array<Int8> {
    return MLSOutputStream.encode(new InterimTranscriptHashInput(auth.confirmation_tag))
    }

    static public func sign(wireFormat: WireFormat, content: FramedContent, suite: MlsCipherSuite, sigPriv: Array<Int8>, groupContext: Array<Int8>): AuthenticatedContent {
    if (wireFormat == WireFormat.mls_public_message &&            content.contentType == ContentType.APPLICATION)        {
            throw new Exception("Application data cannot be sent as PublicMessage") {
    }
    let tbs: FramedContentTBS = FramedContentTBS(wireFormat, content, groupContext)
    let signature: Array<Int8> = suite.signWithLabel(sigPriv, "FramedContentTBS", MLSOutputStream.encode(tbs))
    let auth: FramedContentAuthData = FramedContentAuthData(content.contentType, signature, null)
    return AuthenticatedContent(wireFormat, content, auth)
    }

    public func verify(suite: MlsCipherSuite, sigPub: Array<Int8>, context: Array<Int8>): Bool {
    if (wireFormat == WireFormat.mls_public_message &&            content.contentType == ContentType.APPLICATION) {
        return false
    }
    let tbs: FramedContentTBS = FramedContentTBS(wireFormat, content, context)
    return suite.verifyWithLabel(sigPub, "FramedContentTBS", MLSOutputStream.encode(tbs), auth.signature)
    }

    public func writeTo(stream: MLSOutputStream) {
    stream.write(wireFormat)
    stream.write(content)
    stream.write(auth)
    }

}