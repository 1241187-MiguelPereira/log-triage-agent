package io.github.miguelpereira.logtriage.parser;

import org.junit.jupiter.api.Test;

import java.time.Instant;

import static org.junit.jupiter.api.Assertions.*;

class AuthLogParserTest {

    private final AuthLogParser parser = new AuthLogParser();
    private final FailureHitCounter hitCounter = new FailureHitCounter();

    @Test
    void parsesServerLifecycleLinesWithTimestampAndPid() {
        // Linha 1 literal de samples/lab-auth-29lines.log
        String listeningLine = "2026-12-03T20:53:29.918777+00:00 victim sshd[1]: Server listening on 0.0.0.0 port 22.";
        AuthEvent listeningEvent = parser.parseLine(listeningLine);

        assertEquals(Instant.parse("2026-12-03T20:53:29.918777Z"), listeningEvent.timestamp());
        assertTrue(listeningEvent.timestampOptional().isPresent());
        assertEquals(1, listeningEvent.pid());
        assertEquals(EventType.SERVER_LIFECYCLE, listeningEvent.type());
        assertEquals(listeningLine, listeningEvent.rawLine());

        // Linha 6 literal de samples/lab-auth-29lines.log
        String terminatingLine = "2026-12-03T22:12:24.842234+00:00 victim sshd[1]: Received signal 15; terminating.";
        AuthEvent terminatingEvent = parser.parseLine(terminatingLine);

        assertEquals(Instant.parse("2026-12-03T22:12:24.842234Z"), terminatingEvent.timestamp());
        assertEquals(1, terminatingEvent.pid());
        assertEquals(EventType.SERVER_LIFECYCLE, terminatingEvent.type());
    }

    @Test
    void returnsUnknownWithoutThrowingOnMalformedOrBlankLines() {
        AuthEvent malformed = parser.parseLine("linha completamente inesperada sem formato syslog");
        assertNotNull(malformed);
        assertEquals(EventType.UNKNOWN, malformed.type());
        assertNull(malformed.timestamp());
        assertTrue(malformed.timestampOptional().isEmpty());
        assertTrue(malformed.connectionKey().isEmpty());

        AuthEvent blank = parser.parseLine("   ");
        assertNotNull(blank);
        assertEquals(EventType.UNKNOWN, blank.type());
        assertTrue(blank.timestampOptional().isEmpty());
    }
    @Test
    void parsesAuthenticationFailureLinesFromRealSamplesAndCountsHits() {
        // 1. 4th real line from sample
        AuthEvent failedExisting = parser.parseLine(
                "2026-12-03T22:05:09.963464+00:00 victim sshd[11]: Failed password for miguel from 172.28.2.254 port 39276 ssh2");
        assertEquals(EventType.FAILED_PASSWORD, failedExisting.type());
        assertEquals(11, failedExisting.pid());
        assertEquals("miguel", failedExisting.username());
        assertFalse(failedExisting.invalidUser());
        assertEquals("172.28.2.254", failedExisting.sourceIp());
        assertEquals(39276, failedExisting.sourcePort());
        assertTrue(hitCounter.isFailureHit(failedExisting));

        // 2. 9th real line (unexisting user warning)
        AuthEvent invalidUser = parser.parseLine(
                "2026-12-04T11:41:02.931170+00:00 victim sshd[23]: Invalid user admin from 172.28.2.254 port 35718");
        assertEquals(EventType.INVALID_USER, invalidUser.type());
        assertEquals(23, invalidUser.pid());
        assertEquals("admin", invalidUser.username());
        assertTrue(invalidUser.invalidUser());
        assertEquals("172.28.2.254", invalidUser.sourceIp());
        assertEquals(35718, invalidUser.sourcePort());
        assertTrue(hitCounter.isFailureHit(invalidUser));

        // 3. Linha 12 literal de samples/lab-auth-29lines.log (password falhada em utilizador inexistente)
        AuthEvent failedInvalid = parser.parseLine(
                "2026-12-04T11:41:05.205095+00:00 victim sshd[23]: Failed password for invalid user admin from 172.28.2.254 port 35718 ssh2");
        assertEquals(EventType.FAILED_PASSWORD, failedInvalid.type());
        assertEquals("admin", failedInvalid.username());
        assertTrue(failedInvalid.invalidUser());
        assertTrue(hitCounter.isFailureHit(failedInvalid));

        // 4. Linha 4 literal de samples/lab-root-calibration.log (tentativa em root)
        AuthEvent failedRoot = parser.parseLine(
                "2026-12-06T11:34:51.230965+00:00 victim sshd[13]: Failed password for root from 172.28.2.254 port 55204 ssh2");
        assertEquals(EventType.FAILED_PASSWORD, failedRoot.type());
        assertEquals("root", failedRoot.username());
        assertFalse(failedRoot.invalidUser());
        assertTrue(hitCounter.isFailureHit(failedRoot));

        // 5. Linha 11 literal de samples/lab-hydra-calibration.log (excesso de MaxAuthTries)
        AuthEvent maxAuthExceeded = parser.parseLine(
                "2026-12-05T12:37:05.954369+00:00 victim sshd[13]: error: maximum authentication attempts exceeded for miguel from 172.28.2.254 port 36812 ssh2 [preauth]");
        assertEquals(EventType.MAX_AUTH_ATTEMPTS_EXCEEDED, maxAuthExceeded.type());
        assertEquals("miguel", maxAuthExceeded.username());
        assertFalse(maxAuthExceeded.invalidUser());
        assertEquals("172.28.2.254", maxAuthExceeded.sourceIp());
        assertEquals(36812, maxAuthExceeded.sourcePort());
        assertTrue(hitCounter.isFailureHit(maxAuthExceeded));
    }

    @Test
    void distinguishesFailedPublickeyZeroHitsFromOtherFailedAuthMethods() {
        // Linhas sintéticas baseadas no filter.d/sshd.conf (Ponto 5 do analista)
        AuthEvent failedPubkey = parser.parseLine(
                "2026-12-04T11:41:09.963464+00:00 victim sshd[11]: Failed publickey for miguel from 172.28.2.254 port 39276 ssh2: ED25519 SHA256:TEST");
        assertEquals(EventType.FAILED_PUBLICKEY, failedPubkey.type());
        assertEquals("miguel", failedPubkey.username());
        assertFalse(failedPubkey.invalidUser());
        assertEquals("172.28.2.254", failedPubkey.sourceIp());
        assertEquals(39276, failedPubkey.sourcePort());
        assertFalse(hitCounter.isFailureHit(failedPubkey),
                "Failed publickey conta 0 hits (<F-NOFAIL>)");

        AuthEvent failedOtherMethod = parser.parseLine(
                "2026-12-04T11:41:09.963464+00:00 victim sshd[11]: Failed keyboard-interactive/pam for miguel from 172.28.2.254 port 39276 ssh2");
        assertEquals(EventType.FAILED_OTHER_AUTH, failedOtherMethod.type());
        assertEquals("miguel", failedOtherMethod.username());
        assertFalse(failedOtherMethod.invalidUser());
        assertTrue(hitCounter.isFailureHit(failedOtherMethod),
                "Outros métodos Failed <método> contam +1 hit");
    }
    @Test
    void parsesAuthenticationSuccessLinesWithZeroFailureHits() {
        // 1. succes by password
        AuthEvent acceptedPassword = parser.parseLine(
                "2026-12-04T11:41:20.228662+00:00 victim sshd[25]: Accepted password for miguel from 172.28.2.254 port 38328 ssh2");
        assertEquals(EventType.ACCEPTED_PASSWORD, acceptedPassword.type());
        assertEquals(25, acceptedPassword.pid());
        assertEquals("miguel", acceptedPassword.username());
        assertFalse(acceptedPassword.invalidUser());
        assertEquals("172.28.2.254", acceptedPassword.sourceIp());
        assertEquals(38328, acceptedPassword.sourcePort());
        assertNull(acceptedPassword.detail());
        assertFalse(hitCounter.isFailureHit(acceptedPassword),
                "Accepted password conta 0 hits de falha");

        // 2. pubkey success ssh2:
        AuthEvent acceptedPubkeyWithFingerprint = parser.parseLine(
                "2026-12-04T11:42:10.500000+00:00 victim sshd[26]: Accepted publickey for miguel from 172.28.2.254 port 38330 ssh2: ED25519 SHA256:TEST");
        assertEquals(EventType.ACCEPTED_PUBLICKEY, acceptedPubkeyWithFingerprint.type());
        assertEquals(26, acceptedPubkeyWithFingerprint.pid());
        assertEquals("miguel", acceptedPubkeyWithFingerprint.username());
        assertFalse(acceptedPubkeyWithFingerprint.invalidUser());
        assertEquals("172.28.2.254", acceptedPubkeyWithFingerprint.sourceIp());
        assertEquals(38330, acceptedPubkeyWithFingerprint.sourcePort());
        assertNull(acceptedPubkeyWithFingerprint.detail());
        assertFalse(hitCounter.isFailureHit(acceptedPubkeyWithFingerprint),
                "Accepted publickey conta 0 hits de falha");

        // 3. pubKey success withou sufix
        AuthEvent acceptedPubkeyPlain = parser.parseLine(
                "2026-12-04T11:42:15.100000+00:00 victim sshd[27]: Accepted publickey for miguel from 172.28.2.254 port 38332 ssh2");
        assertEquals(EventType.ACCEPTED_PUBLICKEY, acceptedPubkeyPlain.type());
        assertEquals(27, acceptedPubkeyPlain.pid());
        assertEquals("miguel", acceptedPubkeyPlain.username());
        assertFalse(acceptedPubkeyPlain.invalidUser());
        assertEquals("172.28.2.254", acceptedPubkeyPlain.sourceIp());
        assertEquals(38332, acceptedPubkeyPlain.sourcePort());
        assertNull(acceptedPubkeyPlain.detail());
        assertFalse(hitCounter.isFailureHit(acceptedPubkeyPlain));
    }
    @Test
    void parsesDisconnectEventsWithZeroFailureHits() {
        // 1. Received disconnect (sem utilizador, motivo guardado em detail)
        AuthEvent receivedDisconnect = parser.parseLine(
                "2026-12-03T22:05:10.100000+00:00 victim sshd[11]: Received disconnect from 172.28.2.254 port 39276:11: Bye Bye [preauth]");
        assertEquals(EventType.RECEIVED_DISCONNECT, receivedDisconnect.type());
        assertEquals(11, receivedDisconnect.pid());
        assertNull(receivedDisconnect.username());
        assertFalse(receivedDisconnect.invalidUser());
        assertEquals("172.28.2.254", receivedDisconnect.sourceIp());
        assertEquals(39276, receivedDisconnect.sourcePort());
        assertEquals("11: Bye Bye [preauth]", receivedDisconnect.detail());
        assertFalse(hitCounter.isFailureHit(receivedDisconnect));

        // 2. Disconnecting: Too many authentication failures (utilizador existente e inválido)
        AuthEvent tooManyExisting = parser.parseLine(
                "2026-12-05T12:37:05.955000+00:00 victim sshd[13]: Disconnecting authenticating user miguel 172.28.2.254 port 36812: Too many authentication failures [preauth]");
        assertEquals(EventType.DISCONNECTING_TOO_MANY_FAILURES, tooManyExisting.type());
        assertEquals("miguel", tooManyExisting.username());
        assertFalse(tooManyExisting.invalidUser());
        assertEquals("172.28.2.254", tooManyExisting.sourceIp());
        assertEquals(36812, tooManyExisting.sourcePort());
        assertEquals("Too many authentication failures [preauth]", tooManyExisting.detail());
        assertFalse(hitCounter.isFailureHit(tooManyExisting));

        AuthEvent tooManyInvalid = parser.parseLine(
                "2026-12-05T12:37:06.100000+00:00 victim sshd[14]: Disconnecting invalid user admin 172.28.2.254 port 36814: Too many authentication failures [preauth]");
        assertEquals(EventType.DISCONNECTING_TOO_MANY_FAILURES, tooManyInvalid.type());
        assertEquals("admin", tooManyInvalid.username());
        assertTrue(tooManyInvalid.invalidUser());
        assertEquals("172.28.2.254", tooManyInvalid.sourceIp());
        assertEquals(36814, tooManyInvalid.sourcePort());
        assertEquals("Too many authentication failures [preauth]", tooManyInvalid.detail());
        assertFalse(hitCounter.isFailureHit(tooManyInvalid));

        // 3. Connection closed (utilizador existente, inválido e anónimo antes do login)
        AuthEvent closedExisting = parser.parseLine(
                "2026-12-03T22:05:10.200000+00:00 victim sshd[11]: Connection closed by authenticating user miguel 172.28.2.254 port 39276 [preauth]");
        assertEquals(EventType.CONNECTION_CLOSED, closedExisting.type());
        assertEquals("miguel", closedExisting.username());
        assertFalse(closedExisting.invalidUser());
        assertEquals("172.28.2.254", closedExisting.sourceIp());
        assertEquals(39276, closedExisting.sourcePort());
        assertEquals("[preauth]", closedExisting.detail());
        assertFalse(hitCounter.isFailureHit(closedExisting));

        AuthEvent closedInvalid = parser.parseLine(
                "2026-12-04T11:41:05.300000+00:00 victim sshd[23]: Connection closed by invalid user admin 172.28.2.254 port 35718 [preauth]");
        assertEquals(EventType.CONNECTION_CLOSED, closedInvalid.type());
        assertEquals("admin", closedInvalid.username());
        assertTrue(closedInvalid.invalidUser());
        assertEquals("[preauth]", closedInvalid.detail());
        assertFalse(hitCounter.isFailureHit(closedInvalid));

        AuthEvent closedAnon = parser.parseLine(
                "2026-12-04T11:41:06.100000+00:00 victim sshd[24]: Connection closed by 172.28.2.254 port 35720 [preauth]");
        assertEquals(EventType.CONNECTION_CLOSED, closedAnon.type());
        assertNull(closedAnon.username());
        assertFalse(closedAnon.invalidUser());
        assertEquals("172.28.2.254", closedAnon.sourceIp());
        assertEquals(35720, closedAnon.sourcePort());
        assertEquals("[preauth]", closedAnon.detail());
        assertFalse(hitCounter.isFailureHit(closedAnon));

        // 4. Disconnected (fim de sessão autenticada sem [preauth], inválido e anónimo)
        AuthEvent disconnectedSession = parser.parseLine(
                "2026-12-04T11:45:00.000000+00:00 victim sshd[25]: Disconnected from user miguel 172.28.2.254 port 38328");
        assertEquals(EventType.DISCONNECTED, disconnectedSession.type());
        assertEquals("miguel", disconnectedSession.username());
        assertFalse(disconnectedSession.invalidUser());
        assertEquals("172.28.2.254", disconnectedSession.sourceIp());
        assertEquals(38328, disconnectedSession.sourcePort());
        assertNull(disconnectedSession.detail());
        assertFalse(hitCounter.isFailureHit(disconnectedSession));

        AuthEvent disconnectedInvalid = parser.parseLine(
                "2026-12-04T11:46:00.000000+00:00 victim sshd[28]: Disconnected from invalid user admin 172.28.2.254 port 38340 [preauth]");
        assertEquals(EventType.DISCONNECTED, disconnectedInvalid.type());
        assertEquals("admin", disconnectedInvalid.username());
        assertTrue(disconnectedInvalid.invalidUser());
        assertEquals("[preauth]", disconnectedInvalid.detail());
        assertFalse(hitCounter.isFailureHit(disconnectedInvalid));

        AuthEvent disconnectedAnon = parser.parseLine(
                "2026-12-04T11:47:00.000000+00:00 victim sshd[29]: Disconnected from 172.28.2.254 port 38342 [preauth]");
        assertEquals(EventType.DISCONNECTED, disconnectedAnon.type());
        assertNull(disconnectedAnon.username());
        assertFalse(disconnectedAnon.invalidUser());
        assertEquals("172.28.2.254", disconnectedAnon.sourceIp());
        assertEquals(38342, disconnectedAnon.sourcePort());
        assertEquals("[preauth]", disconnectedAnon.detail());
        assertFalse(hitCounter.isFailureHit(disconnectedAnon));
    }

    @Test
    void parsesPamEventsWithZeroFailureHits() {
        // 1. PAM authentication failure (utilizador existente -> extrai rhost e user, sem porto)
        AuthEvent pamFailureExisting = parser.parseLine(
                "2026-12-03T22:05:07.900000+00:00 victim sshd[11]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=172.28.2.254  user=miguel");
        assertEquals(EventType.PAM_AUTH_FAILURE, pamFailureExisting.type());
        assertEquals(11, pamFailureExisting.pid());
        assertEquals("miguel", pamFailureExisting.username());
        assertFalse(pamFailureExisting.invalidUser());
        assertEquals("172.28.2.254", pamFailureExisting.sourceIp());
        assertNull(pamFailureExisting.sourcePort());
        assertEquals("authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=172.28.2.254  user=miguel",
                pamFailureExisting.detail());
        assertFalse(hitCounter.isFailureHit(pamFailureExisting));

        // 2. PAM authentication failure (utilizador inexistente -> sem campo user=)
        AuthEvent pamFailureUnknownUser = parser.parseLine(
                "2026-12-04T11:41:03.100000+00:00 victim sshd[23]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=172.28.2.254");
        assertEquals(EventType.PAM_AUTH_FAILURE, pamFailureUnknownUser.type());
        assertNull(pamFailureUnknownUser.username());
        assertFalse(pamFailureUnknownUser.invalidUser());
        assertEquals("172.28.2.254", pamFailureUnknownUser.sourceIp());
        assertNull(pamFailureUnknownUser.sourcePort());
        assertFalse(hitCounter.isFailureHit(pamFailureUnknownUser));

        // 3. PAM informativo: check pass; user unknown
        AuthEvent pamCheckPass = parser.parseLine(
                "2026-12-04T11:41:03.050000+00:00 victim sshd[23]: pam_unix(sshd:auth): check pass; user unknown");
        assertEquals(EventType.PAM_INFO, pamCheckPass.type());
        assertNull(pamCheckPass.username());
        assertNull(pamCheckPass.sourceIp());
        assertNull(pamCheckPass.sourcePort());
        assertEquals("check pass; user unknown", pamCheckPass.detail());
        assertFalse(hitCounter.isFailureHit(pamCheckPass));

        // 4. PAM informativo: abertura e fecho de sessão
        AuthEvent pamSessionOpened = parser.parseLine(
                "2026-12-04T11:41:20.235000+00:00 victim sshd[25]: pam_unix(sshd:session): session opened for user miguel(uid=1000) by (uid=0)");
        assertEquals(EventType.PAM_INFO, pamSessionOpened.type());
        assertEquals("miguel", pamSessionOpened.username());
        assertNull(pamSessionOpened.sourceIp());
        assertNull(pamSessionOpened.sourcePort());
        assertEquals("session opened for user miguel(uid=1000) by (uid=0)", pamSessionOpened.detail());
        assertFalse(hitCounter.isFailureHit(pamSessionOpened));

        AuthEvent pamSessionClosed = parser.parseLine(
                "2026-12-04T11:45:00.010000+00:00 victim sshd[25]: pam_unix(sshd:session): session closed for user miguel");
        assertEquals(EventType.PAM_INFO, pamSessionClosed.type());
        assertEquals("miguel", pamSessionClosed.username());
        assertNull(pamSessionClosed.sourceIp());
        assertNull(pamSessionClosed.sourcePort());
        assertEquals("session closed for user miguel", pamSessionClosed.detail());
        assertFalse(hitCounter.isFailureHit(pamSessionClosed));

        // 5. PAM informativo: resumo agregado de falhas
        AuthEvent pamMoreFailures = parser.parseLine(
                "2026-12-05T12:37:05.950000+00:00 victim sshd[13]: PAM 2 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=172.28.2.254  user=miguel");
        assertEquals(EventType.PAM_INFO, pamMoreFailures.type());
        assertEquals("miguel", pamMoreFailures.username());
        assertEquals("172.28.2.254", pamMoreFailures.sourceIp());
        assertNull(pamMoreFailures.sourcePort());
        assertEquals("PAM 2 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=172.28.2.254  user=miguel",
                pamMoreFailures.detail());
        assertFalse(hitCounter.isFailureHit(pamMoreFailures));
    }
}