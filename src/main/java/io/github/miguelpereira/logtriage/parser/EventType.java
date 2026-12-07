package io.github.miguelpereira.logtriage.parser;

public enum EventType{
    FAILED_PASSWORD,                 // +1 hit (valid or invalid user)
    FAILED_PUBLICKEY,                // 0 hits (<F-NOFAIL> no filter.d/sshd.conf)
    FAILED_OTHER_AUTH,               // +1 hit (ex.: keyboard-interactive/pam)
    INVALID_USER,                    // +1 hit ("Invalid user X from IP port N")
    MAX_AUTH_ATTEMPTS_EXCEEDED,      // +1 hit ("error: maximum authentication attempts exceeded...")
    ACCEPTED_PASSWORD,               // 0 hits (password sucess)
    ACCEPTED_PUBLICKEY,              // 0 hits (pubkey sucess)
    RECEIVED_DISCONNECT,             // 0 hits ( "Bye Bye [preauth]" from Hydra)
    DISCONNECTING_TOO_MANY_FAILURES, // 0 hits ( MaxAuthTries)
    CONNECTION_CLOSED,               // 0 hits ("Connection closed by...")
    DISCONNECTED,                    // 0 hits ("Disconnected from...")
    PAM_AUTH_FAILURE,                // 0 hits ("pam_unix(sshd:auth): authentication failure...")
    PAM_INFO,                        // 0 hits ("check pass; user unknown", "PAM N more...", sessão)
    SERVER_LIFECYCLE,                // 0 hits ("Server listening...", "Received signal 15...")
    UNKNOWN                          // 0 hits (unexpected or malformed line)
}



