// HandshakeType.cj — 自动翻译
// 源: org.bouncycastle.tls.HandshakeType
// 模块: bouncycastle::tls

class HandshakeType {

    static public func getName(handshakeType: Int16): String {
    match (handshakeType) {
        case hello_request =>
        return "hello_request"
        case client_hello =>
        return "client_hello"
        case server_hello =>
        return "server_hello"
        case certificate =>
        return "certificate"
        case server_key_exchange =>
        return "server_key_exchange"
        case certificate_request =>
        return "certificate_request"
        case server_hello_done =>
        return "server_hello_done"
        case certificate_verify =>
        return "certificate_verify"
        case client_key_exchange =>
        return "client_key_exchange"
        case finished =>
        return "finished"
        case certificate_url =>
        return "certificate_url"
        case certificate_status =>
        return "certificate_status"
        case hello_verify_request =>
        return "hello_verify_request"
        case supplemental_data =>
        return "supplemental_data"
        case new_session_ticket =>
        return "new_session_ticket"
        case end_of_early_data =>
        return "end_of_early_data"
        case hello_retry_request =>
        return "hello_retry_request"
        case encrypted_extensions =>
        return "encrypted_extensions"
        case key_update =>
        return "key_update"
        case message_hash =>
        return "message_hash"
        case ekt_key =>
        return "ekt_key"
        case compressed_certificate =>
        return "compressed_certificate"
        case request_connection_id =>
        return "request_connection_id"
        case new_connection_id =>
        return "new_connection_id"
        case client_certificate_request =>
        return "client_certificate_request"
    }
    }

    static public func getText(handshakeType: Int16): String {
    return getName(handshakeType) + "(" + handshakeType + ")"
    }

    static public func isRecognized(handshakeType: Int16): Bool {
    match (handshakeType) {
        case hello_request =>
        case client_hello =>
        case server_hello =>
        case certificate =>
        case server_key_exchange =>
        case certificate_request =>
        case server_hello_done =>
        case certificate_verify =>
        case client_key_exchange =>
        case finished =>
        case certificate_url =>
        case certificate_status =>
        case hello_verify_request =>
        case supplemental_data =>
        case new_session_ticket =>
        case end_of_early_data =>
        case hello_retry_request =>
        case encrypted_extensions =>
        case key_update =>
        case message_hash =>
        case ekt_key =>
        case compressed_certificate =>
        case request_connection_id =>
        case new_connection_id =>
        case client_certificate_request =>
        return true
    }
    }

}