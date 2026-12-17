package io.mosip.registration.processor.stages.demodedupe;

import io.mosip.registration.processor.core.exception.ApisResourceAccessException;

/**
 * Thrown by {@link SigaService} when the SIGA API itself could not give an answer (unreachable,
 * timeout, 5xx, malformed response, ...) after all retries were exhausted. Kept separate from
 * other {@link ApisResourceAccessException}s (e.g. packet manager failures while reading the
 * applicant's fields) so only a SIGA outage routes the packet to manual verification.
 */
public class SigaUnavailableException extends ApisResourceAccessException {

	private static final long serialVersionUID = 1L;

	public SigaUnavailableException(String message) {
		super(message);
	}

	public SigaUnavailableException(String message, Throwable cause) {
		super(message, cause);
	}
}
