// PublicMessage.cj — 自动翻译
// 源: org.bouncycastle.mls.codec.PublicMessage
// 模块: bouncycastle::mls::codec

use bouncycastle::mls::crypto::MlsCipherSuite
use bouncycastle::mls::crypto::Secret
use bouncycastle::util::Arrays
use std::io

class PublicMessage {

    public func writeTo(stream: MLSOutputStream) {
    stream.write(content)
    stream.write(auth)
    match (content.sender.senderType)        {

        case RESERVED:
        case EXTERNAL:
        case NEW_MEMBER_PROPOSAL:
        case NEW_MEMBER_COMMIT:
            break;
        case MEMBER:
            stream.writeOpaque(membership_tag) {
    }
    }

    static public func protect(authContent: AuthenticatedContent, suite: MlsCipherSuite, membershipKeyBytes: Array<Int8>, groupContextBytes: Array<Int8>): PublicMessage {
    let pt: PublicMessage = PublicMessage(authContent.content, authContent.auth, null)
    if (pt.content.sender.senderType == SenderType.MEMBER)        {
            GroupContext context = (GroupContext)MLSInputStream.decode(groupContextBytes, GroupContext.class);
            Secret membershipKey = new Secret(membershipKeyBytes);
            pt.membership_tag = pt.membershipMac(suite, membershipKey, context) {
    }
    return pt
    }

    public func unprotect(suite: MlsCipherSuite, membership_key: Secret, context: GroupContext): AuthenticatedContent {
    if (content.sender.senderType == SenderType.MEMBER)        {
            byte[] membershipTag = membershipMac(suite, membership_key, context);
            if (!Arrays.constantTimeAreEqual(membershipTag, membership_tag))
            {
                // throw tagMisMatch error!
                throw new IOException("incorrect membership tag") {
        ;
            }
    }
    return AuthenticatedContent(WireFormat.mls_public_message, content, auth)
    }

    public func membershipMac(suite: MlsCipherSuite, membershipKey: Secret, context: GroupContext): Array<Int8> {
    // MAC(membership_key, AuthenticatedContentTBM)
    tentTBM)        FramedContentTBS tbs = new FramedContentTBS(            WireFormat.mls_public_message,            content,            context);        AuthenticatedContentTBM tbm = new AuthenticatedContentTBM(tbs, auth);        Secret ikm = new Secret(MLSOutputStream.encode(tbm));        Secret membership_tag = Secret.extract(suite, membershipKey, ikm);        return membership_tag.value()
    }

}