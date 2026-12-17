package io.mosip.registration.processor.credentialrequestor.stage;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.mosip.biometrics.util.ConvertRequestDto;
import io.mosip.biometrics.util.face.FaceDecoder;
import io.mosip.kernel.biometrics.commons.CbeffValidator;
import io.mosip.kernel.biometrics.entities.BIR;
import io.mosip.kernel.biometrics.entities.BiometricRecord;
import io.mosip.kernel.core.exception.BaseUncheckedException;
import io.mosip.kernel.core.exception.ServiceError;
import io.mosip.kernel.core.logger.spi.Logger;
import io.mosip.kernel.core.util.CryptoUtil;
import io.mosip.kernel.core.util.DateUtils;
import io.mosip.registration.processor.core.abstractverticle.*;
import io.mosip.registration.processor.core.code.EventId;
import io.mosip.registration.processor.core.code.EventName;
import io.mosip.registration.processor.core.code.EventType;
import io.mosip.registration.processor.core.code.*;
import io.mosip.registration.processor.core.common.rest.dto.ErrorDTO;
import io.mosip.registration.processor.core.constant.*;
import io.mosip.registration.processor.core.exception.ApisResourceAccessException;
import io.mosip.registration.processor.core.exception.util.PlatformErrorMessages;
import io.mosip.registration.processor.core.exception.util.PlatformSuccessMessages;
import io.mosip.registration.processor.core.http.RequestWrapper;
import io.mosip.registration.processor.core.http.ResponseWrapper;
import io.mosip.registration.processor.core.idrepo.dto.CredentialRequestDto;
import io.mosip.registration.processor.core.idrepo.dto.CredentialResponseDto;
import io.mosip.registration.processor.core.idrepo.dto.Documents;
import io.mosip.registration.processor.core.idrepo.dto.VidInfoDTO;
import io.mosip.registration.processor.core.idrepo.dto.VidsInfosDTO;
import io.mosip.registration.processor.core.logger.LogDescription;
import io.mosip.registration.processor.core.logger.RegProcessorLogger;
import io.mosip.registration.processor.core.spi.restclient.RegistrationProcessorRestClientService;
import io.mosip.registration.processor.core.status.util.StatusUtil;
import io.mosip.registration.processor.core.status.util.TrimExceptionMessage;
import io.mosip.registration.processor.core.util.JsonUtil;
import io.mosip.registration.processor.credentialrequestor.dto.CredentialPartner;
import io.mosip.registration.processor.credentialrequestor.stage.exception.VidNotAvailableException;
import io.mosip.registration.processor.credentialrequestor.util.CredentialPartnerUtil;
import io.mosip.registration.processor.packet.storage.utils.Utilities;
import io.mosip.registration.processor.rest.client.audit.builder.AuditLogRequestBuilder;
import io.mosip.registration.processor.status.code.RegistrationStatusCode;
import io.mosip.registration.processor.status.code.RegistrationType;
import io.mosip.registration.processor.status.dto.InternalRegistrationStatusDto;
import io.mosip.registration.processor.status.dto.RegistrationStatusDto;
import io.mosip.registration.processor.status.service.RegistrationStatusService;
import org.apache.commons.collections.CollectionUtils;
import org.apache.commons.lang.StringUtils;
import org.apache.commons.lang3.exception.ExceptionUtils;
import org.json.JSONArray;
import org.json.simple.JSONObject;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.cloud.context.config.annotation.RefreshScope;
import org.springframework.context.annotation.ComponentScan;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.scheduling.annotation.EnableScheduling;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.stream.Collectors;

/**
 * The Class PrintStage.
 * 
 * @author M1048358 Alok
 * @author Ranjitha Siddegowda
 * @author Sowmya
 */
@RefreshScope
@Service
@Configuration
@EnableScheduling
@ComponentScan(basePackages = { "${mosip.auth.adapter.impl.basepackage}",
		"io.mosip.registration.processor.core.config",
		"io.mosip.registration.processor.stages.config", 
		"io.mosip.registration.processor.credentialrequestor.config",
		"io.mosip.registrationprocessor.stages.config",
		"io.mosip.registration.processor.status.config",
		"io.mosip.registration.processor.rest.client.config", 
		"io.mosip.registration.processor.packet.storage.config",
		"io.mosip.registration.processor.packet.manager.config", 
		"io.mosip.kernel.idobjectvalidator.config",
		"io.mosip.registration.processor.core.kernel.beans" })
public class CredentialRequestorStage extends MosipVerticleAPIManager {
	
	private static final String STAGE_PROPERTY_PREFIX = "mosip.regproc.credentialrequestor.";
	private static final String STAGE_NAME = "PrintingStage";
	private Random sr = null;
	private static final int max = 999999;
	private static final int min = 100000;

	/** The reg proc logger. */
	private static Logger regProcLogger = RegProcessorLogger.getLogger(CredentialRequestorStage.class);

	/** The cluster manager url. */
	@Value("${vertx.cluster.configuration}")
	private String clusterManagerUrl;


	/** The core audit request builder. */
	@Autowired
	private AuditLogRequestBuilder auditLogRequestBuilder;

	/** The mosip event bus. */
	private MosipEventBus mosipEventBus;

	/** The registration status service. */
	@Autowired
	RegistrationStatusService<String, InternalRegistrationStatusDto, RegistrationStatusDto> registrationStatusService;

	/** worker pool size. */
	@Value("${worker.pool.size}")
	private Integer workerPoolSize;

	/** After this time intervel, message should be considered as expired (In seconds). */
	@Value("${mosip.regproc.credentialrequestor.message.expiry-time-limit}")
	private Long messageExpiryTimeLimit;

	@Value("${mosip.registration.processor.encrypt:false}")
	private boolean encrypt;

	@Value("${mosip.regproc.credentialrequestor.credissuer.url:https://autenticacao.gov.st/api/credentials/issue/client/bulk}")
	private String credIssuerUrl;

	@Value("${mosip.regproc.credentialrequestor.credissuer.reissue-url:https://autenticacao.gov.st/api/credentials/issue/client/reissue}")
	private String credIssuerReissueUrl;

	@Value("${mosip.regproc.credentialrequestor.credissuer.reissue-queue:true}")
	private boolean credIssuerReissueQueue;

	@Value("${mosip.regproc.credentialrequestor.credissuer.auth:Bearer 70e09182bf0e4abf81a431d89b066bb1}")
	private String credIssuerAuthHeader;

	@Value("${mosip.regproc.credentialrequestor.credissuer.template-id:DC6C616359D5}")
	private String credIssuerTemplateId;

	@Value("${mosip.regproc.credentialrequestor.credissuer.issuer-org-code:DEFAU-QZQ8Q}")
	private String issuerOrgCode;

	@Value("${mosip.regproc.credentialrequestor.credissuer.issuer-email:issuer.stp@gov.st}")
	private String issuerEmail;

	@Value("${mosip.regproc.credentialrequestor.credissuer.mode:issue_and_notify}")
	private String credIssuerModeOfIssuance;

	@Value("${mosip.regproc.credentialrequestor.credissuer.nid-validity-years:5}")
	private int credIssuerValidityYears;

	@Value("${mosip.regproc.credentialrequestor.credissuer.max-retries:3}")
	private int credIssuerMaxRetries;

	@Value("${mosip.regproc.credentialrequestor.credissuer.retry-delay-ms:2000}")
	private long credIssuerRetryDelayMs;

	@Value("${mosip.regproc.national-id.field-name:nationalId}")
	private String nationalIdFieldName;

	/** Mosip router for APIs */
	@Autowired
	MosipRouter router;

	private static final String SEPERATOR = "::";

	@Autowired
	private RegistrationProcessorRestClientService<Object> restClientService;

	@Autowired
	private ObjectMapper mapper;

	@Autowired
	private Environment env;

	private static final String DATETIME_PATTERN = "mosip.registration.processor.datetime.pattern";

	private static final String ISSUERS = "mosip.registration.processor.issuer";

	@Value("#{T(java.util.Arrays).asList('${mosip.registration.processor.credential.default.partner-ids:}')}")
	private List<String> defaultPartners;

	/** Field names read by buildCredIssuerRequest */
	private static final List<String> CRED_ISSUER_FIELDS = Arrays.asList("firstName", "surname", "addressLine1",
			"addressLine2", "municipality", "town", "dateOfBirth", "gender", "email", "height",
			"countryOfCitizenship", "maritalStatus");

	private static String COMMA = ",";
	private static String HASH_DELIMITER = "#";

	@Autowired
	private Utilities utilities;

	@Autowired
	private CredentialPartnerUtil credentialPartnerUtil;

	@Override
	protected String getPropertyPrefix() {
		return STAGE_PROPERTY_PREFIX;
	}

	/**
	 * Stored as reg_stage_name. The reprocessor derives the bus address from it via
	 * MessageBusUtil ("PrintingStage" -> "printing" -> printing-bus-in), so it must match the
	 * PRINTING_BUS_IN/OUT addresses this stage consumes and sends on. The default (class name)
	 * would map to credential-requestor-bus-in, which nothing consumes, and reprocessed packets
	 * would never reach this stage again.
	 */
	@Override
	protected String getStageName() {
		return STAGE_NAME;
	}

	/**
	 * Deploy verticle.
	 */
	public void deployVerticle() {
		mosipEventBus = this.getEventBus(this, clusterManagerUrl, workerPoolSize);
		this.consumeAndSend(mosipEventBus, MessageBusAddress.PRINTING_BUS_IN, MessageBusAddress.PRINTING_BUS_OUT,
				messageExpiryTimeLimit);
	}

	/*
	 * (non-Javadoc)
	 * 
	 * @see
	 * io.mosip.registration.processor.core.spi.eventbus.EventBusManager#process(
	 * java.lang.Object)
	 */
	@Override
	public MessageDTO process(MessageDTO object) {
		TrimExceptionMessage trimeExpMessage = new TrimExceptionMessage();
		object.setMessageBusAddress(MessageBusAddress.PRINTING_BUS_IN);
		object.setInternalError(Boolean.FALSE);
		object.setIsValid(Boolean.FALSE);
		LogDescription description = new LogDescription();

		boolean isTransactionSuccessful = false;
		String uin = null;
		String nid = null;
		String refIds = null;
		String regId = object.getRid();
		regProcLogger.debug(LoggerFileConstant.SESSIONID.toString(), LoggerFileConstant.REGISTRATIONID.toString(),
				regId, "PrintStage::process()::entry");

		InternalRegistrationStatusDto registrationStatusDto = null;
		RequestWrapper<CredentialRequestDto> requestWrapper = new RequestWrapper<>();
		ResponseWrapper<?> responseWrapper = null;
		CredentialResponseDto credentialResponseDto;
		try {
			registrationStatusDto = registrationStatusService.getRegistrationStatus(
					regId, object.getReg_type(), object.getIteration(), object.getWorkflowInstanceId());
			registrationStatusDto
					.setLatestTransactionTypeCode(RegistrationTransactionTypeCode.PRINT_SERVICE.toString());
			registrationStatusDto.setRegistrationStageName(getStageName());
			JSONObject jsonObject = utilities.idrepoRetrieveIdentityByRid(regId);
			uin = JsonUtil.getJSONValue(jsonObject, IdType.UIN.toString());
			nid = JsonUtil.getJSONValue(jsonObject, nationalIdFieldName);
			if (uin == null) {
				regProcLogger.error(LoggerFileConstant.SESSIONID.toString(),
						LoggerFileConstant.REGISTRATIONID.toString(), null,
						PlatformErrorMessages.RPR_PRT_UIN_NOT_FOUND_IN_DATABASE.name());
				object.setIsValid(Boolean.FALSE);
				isTransactionSuccessful = false;
				description.setMessage(PlatformErrorMessages.RPR_PRT_PRINT_REQUEST_FAILED.getMessage());
				description.setCode(PlatformErrorMessages.RPR_PRT_PRINT_REQUEST_FAILED.getCode());

				registrationStatusDto.setStatusComment(
						StatusUtil.UIN_NOT_FOUND_IN_DATABASE.getMessage());
				registrationStatusDto.setSubStatusCode(StatusUtil.UIN_NOT_FOUND_IN_DATABASE.getCode());
				registrationStatusDto
						.setLatestTransactionStatusCode(RegistrationTransactionStatusCode.FAILED.toString());
				registrationStatusDto
						.setLatestTransactionTypeCode(RegistrationTransactionTypeCode.PRINT_SERVICE.toString());

			} else {
				requestWrapper.setId(env.getProperty("mosip.registration.processor.credential.request.service.id"));
				DateTimeFormatter format = DateTimeFormatter.ofPattern(env.getProperty(DATETIME_PATTERN));
				requestWrapper.setVersion("1.0");
				List<CredentialPartner> allIssuerList = credentialPartnerUtil.getAllCredentialPartners().getPartners();
				// filtering with default partner ids and process
				List<CredentialPartner> filteredPartners = allIssuerList.stream()
						.filter(issuer -> defaultPartners.contains(issuer.getId()))
						.filter(issuer -> (issuer.getProcess() == null) || (issuer.getProcess().contains(object.getReg_type())))
						.collect(Collectors.toList());
				filteredPartners.addAll(credentialPartnerUtil.getCredentialPartners(
						regId, registrationStatusDto.getRegistrationType(), jsonObject));
				for (CredentialPartner key : filteredPartners) {
					CredentialRequestDto credentialRequestDto = getCredentialRequestDto(regId, registrationStatusDto.getRegistrationType(), key);
					LocalDateTime localdatetime = LocalDateTime.parse(
							DateUtils.getUTCCurrentDateTimeString(env.getProperty(DATETIME_PATTERN)), format);
					requestWrapper.setRequesttime(localdatetime);
					requestWrapper.setRequest(credentialRequestDto);
					// issuers with appIdBasedCredentialIdSuffix is calling v1 api and for others stage is calling v2 api for credential
					if (StringUtils.isNotEmpty(key.getAppIdBasedCredentialIdSuffix())) {
						List<String> pathsegments = new ArrayList<>();
						pathsegments.add(regId + key.getAppIdBasedCredentialIdSuffix()); //  #PDF suffix is added to identify the requested credential via rid
						responseWrapper = (ResponseWrapper<?>) restClientService.postApi(ApiName.CREDENTIALREQUESTV2, MediaType.APPLICATION_JSON, pathsegments, null,
									null, requestWrapper, ResponseWrapper.class);
					} else {
						responseWrapper = (ResponseWrapper<?>) restClientService.postApi(ApiName.CREDENTIALREQUEST, null, null,
								requestWrapper, ResponseWrapper.class, MediaType.APPLICATION_JSON);
					}
					if (responseWrapper.getErrors() != null && !responseWrapper.getErrors().isEmpty()) {
						ErrorDTO error = responseWrapper.getErrors().get(0);
						object.setIsValid(Boolean.FALSE);
						isTransactionSuccessful = false;
						registrationStatusDto.setRefId(refIds);
						description.setMessage(PlatformErrorMessages.RPR_PRT_PRINT_REQUEST_FAILED.getMessage());
						description.setCode(PlatformErrorMessages.RPR_PRT_PRINT_REQUEST_FAILED.getCode());

						registrationStatusDto.setStatusComment(
								StatusUtil.PRINT_REQUEST_FAILED.getMessage() + SEPERATOR + error.getMessage());
						registrationStatusDto.setSubStatusCode(StatusUtil.PRINT_REQUEST_FAILED.getCode());
						registrationStatusDto
								.setLatestTransactionStatusCode(RegistrationTransactionStatusCode.REPROCESS.toString());
						registrationStatusDto
								.setLatestTransactionTypeCode(RegistrationTransactionTypeCode.PRINT_SERVICE.toString());
						break;
					} else {
						credentialResponseDto = mapper.readValue(mapper.writeValueAsString(responseWrapper.getResponse()),
								CredentialResponseDto.class);
						refIds = credentialResponseDto.getRequestId();
						isTransactionSuccessful = true;
					}
				}
				if (isTransactionSuccessful) {
					String identifier = (nid != null && !nid.isEmpty()) ? nid : uin;
					callCredIssuer(regId, uin, identifier, registrationStatusDto.getRegistrationType(), jsonObject);
					registrationStatusDto.setRefId(refIds);
					object.setIsValid(Boolean.TRUE);
					description.setMessage(PlatformSuccessMessages.RPR_PRINT_STAGE_REQUEST_SUCCESS.getMessage());
					description.setCode(PlatformSuccessMessages.RPR_PRINT_STAGE_REQUEST_SUCCESS.getCode());
					registrationStatusDto.setStatusComment(
							trimeExpMessage.trimExceptionMessage(StatusUtil.PRINT_REQUEST_SUCCESS.getMessage()));
					registrationStatusDto.setSubStatusCode(StatusUtil.PRINT_REQUEST_SUCCESS.getCode());
					registrationStatusDto
							.setLatestTransactionStatusCode(RegistrationTransactionStatusCode.PROCESSED.toString());
					registrationStatusDto
							.setLatestTransactionTypeCode(RegistrationTransactionTypeCode.PRINT_SERVICE.toString());

					regProcLogger.debug(LoggerFileConstant.SESSIONID.toString(),
							LoggerFileConstant.REGISTRATIONID.toString(), regId, "PrintStage::process()::exit");
				}
			}
		} catch (ApisResourceAccessException e) {
			regProcLogger.error(LoggerFileConstant.SESSIONID.toString(), LoggerFileConstant.REGISTRATIONID.toString(),
					regId, PlatformErrorMessages.RPR_PRT_PRINT_REQUEST_FAILED.name() + e.getMessage()
							+ ExceptionUtils.getStackTrace(e));
			registrationStatusDto
					.setLatestTransactionStatusCode(RegistrationTransactionStatusCode.REPROCESS.toString());
			registrationStatusDto.setStatusComment(trimeExpMessage.trimExceptionMessage(
					StatusUtil.API_RESOUCE_ACCESS_FAILED.getMessage() + SEPERATOR + e.getMessage()));
			registrationStatusDto.setSubStatusCode(StatusUtil.API_RESOUCE_ACCESS_FAILED.getCode());
			description.setMessage(PlatformErrorMessages.RPR_PRT_PRINT_REQUEST_FAILED.getMessage());
			description.setCode(PlatformErrorMessages.RPR_PRT_PRINT_REQUEST_FAILED.getCode());
			object.setInternalError(Boolean.TRUE);
		} catch (IOException e) {
			regProcLogger.error(LoggerFileConstant.SESSIONID.toString(), LoggerFileConstant.REGISTRATIONID.toString(),
					regId, PlatformErrorMessages.RPR_PRT_PRINT_REQUEST_FAILED.name() + e.getMessage()
							+ ExceptionUtils.getStackTrace(e));
			registrationStatusDto
					.setLatestTransactionStatusCode(RegistrationTransactionStatusCode.REPROCESS.toString());
			registrationStatusDto.setStatusComment(
					trimeExpMessage.trimExceptionMessage(StatusUtil.IO_EXCEPTION.getMessage() + e.getMessage()));
			registrationStatusDto.setSubStatusCode(StatusUtil.IO_EXCEPTION.getCode());
			description.setMessage(PlatformErrorMessages.RPR_PRT_PRINT_REQUEST_FAILED.getMessage());
			description.setCode(PlatformErrorMessages.RPR_PRT_PRINT_REQUEST_FAILED.getCode());
			object.setInternalError(Boolean.TRUE);
		} catch (Exception e) {
			regProcLogger.error(LoggerFileConstant.SESSIONID.toString(), LoggerFileConstant.REGISTRATIONID.toString(),
					regId, PlatformErrorMessages.RPR_PRT_PRINT_REQUEST_FAILED.name() + e.getMessage()
							+ ExceptionUtils.getStackTrace(e));
			registrationStatusDto
					.setLatestTransactionStatusCode(RegistrationTransactionStatusCode.REPROCESS.toString());
			registrationStatusDto.setStatusComment(
					trimeExpMessage.trimExceptionMessage(StatusUtil.UNKNOWN_EXCEPTION_OCCURED.getMessage()));
			registrationStatusDto.setSubStatusCode(StatusUtil.UNKNOWN_EXCEPTION_OCCURED.getCode());
			description.setMessage(PlatformErrorMessages.RPR_PRT_PRINT_REQUEST_FAILED.getMessage());
			description.setCode(PlatformErrorMessages.RPR_PRT_PRINT_REQUEST_FAILED.getCode());
			object.setInternalError(Boolean.TRUE);
		}
		finally {
			if (object.getInternalError()) {
				updateErrorFlags(registrationStatusDto, object);
			}
			String eventId = "";
			String eventName = "";
			String eventType = "";
			eventId = isTransactionSuccessful ? EventId.RPR_402.toString() : EventId.RPR_405.toString();
			eventName = eventId.equalsIgnoreCase(EventId.RPR_402.toString()) ? EventName.UPDATE.toString()
					: EventName.EXCEPTION.toString();
			eventType = eventId.equalsIgnoreCase(EventId.RPR_402.toString()) ? EventType.BUSINESS.toString()
					: EventType.SYSTEM.toString();
			/** Module-Id can be Both Success/Error code */
			String moduleId = isTransactionSuccessful
					? PlatformSuccessMessages.RPR_PRINT_STAGE_REQUEST_SUCCESS.getCode()
					: description.getCode();
			String moduleName = ModuleName.PRINT_STAGE.toString();
			registrationStatusService.updateRegistrationStatus(registrationStatusDto, moduleId, moduleName);

			auditLogRequestBuilder.createAuditRequestBuilder(description.getMessage(), eventId, eventName, eventType,
					moduleId, moduleName, regId);

		}
		return object;
	}

	private CredentialRequestDto getCredentialRequestDto(String regId, String process, CredentialPartner key) {
		CredentialRequestDto credentialRequestDto = new CredentialRequestDto();
		Map<String, Object> additionalAttributes=new HashMap<>();

		credentialRequestDto.setCredentialType(key.getCredentialType());
		credentialRequestDto.setEncrypt(encrypt);

		credentialRequestDto.setId(regId);

		credentialRequestDto.setIssuer(key.getPartnerId());

		credentialRequestDto.setEncryptionKey(generatePin());
		additionalAttributes.put("templateTypeCode", key.getTemplate());
		additionalAttributes.put("registrationId", regId);
		if (CollectionUtils.isNotEmpty(key.getMetaInfoFields()))
			getAdditionalCredentialFields(regId, process, key.getMetaInfoFields(), additionalAttributes);
		credentialRequestDto.setAdditionalData(additionalAttributes);

		return credentialRequestDto;
	}

	private void getAdditionalCredentialFields(String regId, String process,
											   List<String> metaInfoFields,
											   Map<String, Object> additionalAttributes) {
		try {
			Map<String,String> metaInfo = utilities.getPacketManagerService().getMetaInfo(regId, process, ProviderStageName.CREDENTIAL_REQUESTOR);
			JSONArray metadata = new JSONArray(metaInfo.get(JsonConstant.METADATA));
			for(int i=0; i<metadata.length(); i++){
				org.json.JSONObject jsonObject = metadata.getJSONObject(i);
				if (metaInfoFields.contains(jsonObject.getString("label"))){
					additionalAttributes.put(jsonObject.getString("label"), jsonObject.getString("value"));
				}
			}

		} catch (Exception e) {
			regProcLogger.error(LoggerFileConstant.SESSIONID.toString(), LoggerFileConstant.REGISTRATIONID.toString(),
					regId, RegistrationStatusCode.FAILED + e.getMessage() + ExceptionUtils.getStackTrace(e));
			throw new BaseUncheckedException(PlatformErrorMessages.RPR_PRT_PARSING_ADDITIONAL_CRED_CONFIG.getCode(),
					PlatformErrorMessages.RPR_PRT_PARSING_ADDITIONAL_CRED_CONFIG.getMessage(), e);
		}
	}

	private void callCredIssuer(String regId, String uin, String identifier, String process, JSONObject idrepoIdentity) {
		boolean isReissue = RegistrationType.UPDATE.name().equalsIgnoreCase(process)
				|| RegistrationType.RES_UPDATE.name().equalsIgnoreCase(process);
		Map<String, String> fieldMap = getCredentialFieldMap(regId, process);
		if (isReissue) {
			// update packet carries only the changed fields, so fill the rest from the (already updated) id repo identity
			mergeIdrepoFields(regId, fieldMap, idrepoIdentity);
			if (StringUtils.isEmpty(fieldMap.get("face"))) {
				addFaceFromIdrepo(regId, uin, fieldMap);
			}
		}
		Map<String, Object> request = buildCredIssuerRequest(regId, identifier, fieldMap, isReissue);

		regProcLogger.info(LoggerFileConstant.SESSIONID.toString(), LoggerFileConstant.REGISTRATIONID.toString(), regId,
				"PrintServiceImpl::callCredIssuer():: credIssuer " + (isReissue ? "reissue" : "issue")
						+ " API request created");

		// TODO: remove before production
		try {
			String serialized = mapper.writeValueAsString(request);
			regProcLogger.info(LoggerFileConstant.SESSIONID.toString(), LoggerFileConstant.REGISTRATIONID.toString(), regId,
					"PrintServiceImpl::callCredIssuer():: request payload size: " + serialized.length() + " bytes | payload: " + serialized);
		} catch (Exception logEx) {
			regProcLogger.warn(LoggerFileConstant.SESSIONID.toString(), LoggerFileConstant.REGISTRATIONID.toString(), regId,
					"PrintServiceImpl::callCredIssuer():: failed to serialise request for logging: " + logEx.getMessage());
		}

		HttpHeaders headers = new HttpHeaders();
		headers.set("Authorization", credIssuerAuthHeader);
		headers.setContentType(MediaType.APPLICATION_JSON);
		HttpEntity<Object> requestEntity = new HttpEntity<>(request, headers);
		String url;
		List<String> queryParamNames;
		List<Object> queryParamValues;
		if (isReissue) {
			url = credIssuerReissueUrl;
			queryParamNames = Collections.singletonList("queue");
			queryParamValues = Collections.singletonList(credIssuerReissueQueue);
		} else {
			url = credIssuerUrl;
			queryParamNames = Arrays.asList("credential_template", "mode_of_issuance");
			queryParamValues = Arrays.asList(credIssuerTemplateId, credIssuerModeOfIssuance);
		}

		Exception lastException = null;
		for (int attempt = 1; attempt <= credIssuerMaxRetries; attempt++) {
			try {
				restClientService.postApi(url, MediaType.APPLICATION_JSON, null, queryParamNames,
						queryParamValues, requestEntity, Object.class);
				regProcLogger.info(LoggerFileConstant.SESSIONID.toString(), LoggerFileConstant.REGISTRATIONID.toString(), regId,
						"PrintServiceImpl::callCredIssuer():: credIssuer API called successfully on attempt " + attempt);
				return;
			} catch (Exception e) {
				lastException = e;
				regProcLogger.warn(LoggerFileConstant.SESSIONID.toString(), LoggerFileConstant.REGISTRATIONID.toString(), regId,
						"PrintServiceImpl::callCredIssuer():: attempt " + attempt + " of " + credIssuerMaxRetries
								+ " failed: " + e.getMessage());
				if (attempt < credIssuerMaxRetries) {
					try {
						Thread.sleep(credIssuerRetryDelayMs);
					} catch (InterruptedException ie) {
						Thread.currentThread().interrupt();
						throw new RuntimeException("credIssuer retry interrupted", ie);
					}
				}
			}
		}
		if (lastException != null) {
			regProcLogger.error(LoggerFileConstant.SESSIONID.toString(), LoggerFileConstant.REGISTRATIONID.toString(), regId,
				"PrintServiceImpl::callCredIssuer():: all " + credIssuerMaxRetries + " attempts failed: "
						+ lastException.getMessage() + ExceptionUtils.getStackTrace(lastException));
		}
		throw new RuntimeException("credIssuer call failed after " + credIssuerMaxRetries + " attempts", lastException);
	}

	private Map<String, String> getCredentialFieldMap(String regId, String process) {
		Map<String, String> fieldMap = new HashMap<>();
		try {
			JSONObject regProcessorIdentityJson = utilities.getRegistrationProcessorMappingJson(MappingJsonConstants.IDENTITY);

			String dob = JsonUtil.getJSONValue(JsonUtil.getJSONObject(regProcessorIdentityJson, MappingJsonConstants.DOB),
					MappingJsonConstants.VALUE);
			String gender = JsonUtil.getJSONValue(JsonUtil.getJSONObject(regProcessorIdentityJson, MappingJsonConstants.GENDER),
					MappingJsonConstants.VALUE);
			String email = JsonUtil.getJSONValue(JsonUtil.getJSONObject(regProcessorIdentityJson, MappingJsonConstants.EMAIL),
					MappingJsonConstants.VALUE);

			List<String> fields = new ArrayList<>(Arrays.asList("firstName","surname","addressLine1","addressLine2",
					"municipality","town",dob,gender,email,"height","countryOfCitizenship","maritalStatus"));

			fieldMap = utilities.getPacketManagerService()
					.getFields(regId, fields, process, ProviderStageName.CREDENTIAL_REQUESTOR);

			regProcLogger.info(LoggerFileConstant.SESSIONID.toString(), LoggerFileConstant.REGISTRATIONID.toString(), "",
					"PrintServiceImpl::getCredentialFieldMap():: Fetched field values for credIssuer API request");

			try {
				List<String> modalities = List.of("Face");
				String individualBiometricsLabel = JsonUtil.getJSONValue(
						JsonUtil.getJSONObject(regProcessorIdentityJson, MappingJsonConstants.INDIVIDUAL_BIOMETRICS),
						MappingJsonConstants.VALUE);
				BiometricRecord biometricRecord = utilities.getPacketManagerService().getBiometrics(
						regId, individualBiometricsLabel, modalities, process, ProviderStageName.CREDENTIAL_REQUESTOR);
				String faceBase64 = getFaceBase64(biometricRecord.getSegments());
				if (faceBase64 != null)
					fieldMap.put("face", faceBase64);
				regProcLogger.info(LoggerFileConstant.SESSIONID.toString(), LoggerFileConstant.REGISTRATIONID.toString(), "",
						"PrintServiceImpl::getCredentialFieldMap():: Fetched face biometric for credIssuer API request");
			} catch (Throwable t) {
				regProcLogger.error(LoggerFileConstant.SESSIONID.toString(), LoggerFileConstant.REGISTRATIONID.toString(), regId,
						"Failed to extract face biometric, proceeding without photo: " + t);
			}

			return fieldMap;
		} catch (Throwable t) {
			regProcLogger.error(LoggerFileConstant.SESSIONID.toString(), LoggerFileConstant.REGISTRATIONID.toString(), regId,
					"Failed to extract credential fields (Throwable): " + t);
			return fieldMap;
		}
	}

	private String getFieldValue(Map<String, String> fieldMap, String key, String preferredLang) {
		String value = fieldMap.get(key);

		if (value == null) return "";

		// If localized JSON array
		if (value.trim().startsWith("[")) {
			return extractLocalizedValue(value, preferredLang);
		}
		return value;
	}

	private String extractLocalizedValue(String jsonArrayString, String preferredLang) {
		try {
			List<Map<String, Object>> list = mapper.readValue(jsonArrayString, List.class);

			for (Map<String, Object> item : list) {
				if (preferredLang.equalsIgnoreCase((String) item.get("language"))) {
					return (String) item.get("value");
				}
			}

			return list.isEmpty() ? null : (String) list.get(0).get("value");
		} catch (Exception e) {
			regProcLogger.error(LoggerFileConstant.SESSIONID.toString(), LoggerFileConstant.REGISTRATIONID.toString(), "",
					"Failed to parse localized field: " + e.getMessage());
			return null;
		}
	}

	private String convertToISODate(String date) {
		try {
			if (date == null) return null;
			LocalDate localDate = LocalDate.parse(date, DateTimeFormatter.ofPattern("yyyy/MM/dd"));
			return localDate.atStartOfDay().toInstant(ZoneOffset.UTC).toString();
		} catch (Exception e) {
			return date;
		}
	}

	private void mergeIdrepoFields(String regId, Map<String, String> fieldMap, JSONObject idrepoIdentity) {
		if (idrepoIdentity == null)
			return;
		for (String field : CRED_ISSUER_FIELDS) {
			Object idrepoValue = idrepoIdentity.get(field);
			if (StringUtils.isNotEmpty(fieldMap.get(field)) || idrepoValue == null)
				continue;
			try {
				fieldMap.put(field, idrepoValue instanceof String ? (String) idrepoValue
						: mapper.writeValueAsString(idrepoValue));
			} catch (Exception e) {
				regProcLogger.error(LoggerFileConstant.SESSIONID.toString(), LoggerFileConstant.REGISTRATIONID.toString(), regId,
						"PrintServiceImpl::mergeIdrepoFields():: failed to read field " + field + " from id repo: " + e.getMessage());
			}
		}
		regProcLogger.info(LoggerFileConstant.SESSIONID.toString(), LoggerFileConstant.REGISTRATIONID.toString(), regId,
				"PrintServiceImpl::mergeIdrepoFields():: Merged id repo field values for credIssuer reissue request");
	}

	private void addFaceFromIdrepo(String regId, String uin, Map<String, String> fieldMap) {
		try {
			List<Documents> documents = utilities.retrieveIdrepoDocument(uin);
			if (documents == null)
				return;
			for (Documents document : documents) {
				if (MappingJsonConstants.INDIVIDUAL_BIOMETRICS.equalsIgnoreCase(document.getCategory())
						&& StringUtils.isNotEmpty(document.getValue())) {
					BIR bir = CbeffValidator.getBIRFromXML(CryptoUtil.decodeURLSafeBase64(document.getValue()));
					String face = getFaceBase64(bir.getBirs());
					if (face != null)
						fieldMap.put("face", face);
					break;
				}
			}
			regProcLogger.info(LoggerFileConstant.SESSIONID.toString(), LoggerFileConstant.REGISTRATIONID.toString(), regId,
					"PrintServiceImpl::addFaceFromIdrepo():: Fetched face biometric from id repo for credIssuer reissue request");
		} catch (Throwable t) {
			regProcLogger.error(LoggerFileConstant.SESSIONID.toString(), LoggerFileConstant.REGISTRATIONID.toString(), regId,
					"Failed to extract face biometric from id repo, proceeding without photo: " + t);
		}
	}

	private String getFaceBase64(List<BIR> segments) throws Exception {
		for (BIR bir : segments) {
			if ("Face".equalsIgnoreCase(bir.getBdbInfo().getType().get(0).value())) {
				ConvertRequestDto convertRequestDto = new ConvertRequestDto();
				convertRequestDto.setInputBytes(bir.getBdb());
				convertRequestDto.setVersion("ISO19794_5_2011");
				byte[] imageBytes = FaceDecoder.convertFaceISOToImageBytes(convertRequestDto);
				return Base64.getEncoder().encodeToString(imageBytes);
			}
		}
		return null;
	}

	private Map<String, Object> buildCredIssuerRequest(String regId, String identifier, Map<String, String> fieldMap,
			boolean isReissue) {
		regProcLogger.info(LoggerFileConstant.SESSIONID.toString(), LoggerFileConstant.REGISTRATIONID.toString(), regId,
				"PrintServiceImpl::buildCredIssuerRequest():: Building credIssuer API request");

		Map<String, Object> request = new HashMap<>();
		Map<String, Object> issuerInfo = new HashMap<>();
		String preferredLang = "por";
		issuerInfo.put("org_code", issuerOrgCode);
		issuerInfo.put("email", issuerEmail);
		request.put("issuer_info", issuerInfo);
		request.put("issuer_credential_template_id", credIssuerTemplateId);

		Map<String, Object> metadata = new HashMap<>();
		metadata.put("registrationId", regId);
		request.put("metadata", Collections.singletonList(metadata));

		Map<String, Object> credentialData = new HashMap<>();
		if (isReissue)
			credentialData.put("_credential_id", identifier != null ? identifier : regId);
		credentialData.put("email", getFieldValue(fieldMap, "email", preferredLang));
		credentialData.put("addressLine1", toUpper(getFieldValue(fieldMap, "addressLine1", preferredLang)));
		credentialData.put("addressLine2", toUpper(getFieldValue(fieldMap, "addressLine2", preferredLang)));
		credentialData.put("addressLine3", toUpper(getFieldValue(fieldMap, "municipality", preferredLang)));
		credentialData.put("addressLine4", toUpper(getFieldValue(fieldMap, "town", preferredLang)));
		credentialData.put("surnameLine1", toUpper(getFieldValue(fieldMap, "surname", preferredLang)));
		credentialData.put("surnameLine2", null);
		credentialData.put("firstName", toUpper(getFieldValue(fieldMap, "firstName", preferredLang)));
		credentialData.put("sex", toGenderCode(getFieldValue(fieldMap, "gender", preferredLang)));
		credentialData.put("height", getFieldValue(fieldMap, "height", preferredLang));
		credentialData.put("NID", identifier != null ? identifier : regId);
		credentialData.put("nationality", toUpper(getFieldValue(fieldMap, "countryOfCitizenship", preferredLang)));
		String expiresAt = LocalDate.now().plusYears(credIssuerValidityYears)
				.atStartOfDay().toInstant(ZoneOffset.UTC).toString().replace("Z", ".000Z");
		credentialData.put("expiresAt", expiresAt);
		credentialData.put("dateOfBirth", convertToISODate(getFieldValue(fieldMap, "dateOfBirth", preferredLang)));
		credentialData.put("maritalStatus", toUpper(getFieldValue(fieldMap, "maritalStatus", preferredLang)));

		Map<String, Object> photo = new HashMap<>();
		photo.put("storage", "base64");
		photo.put("name", "photograph.jpg");
		String faceFromPacket = getFieldValue(fieldMap, "face", preferredLang);
		photo.put("url", "data:image/jpg;base64," + faceFromPacket);
		photo.put("size", 1);
		photo.put("type", "image/jpg");
		photo.put("originalName", "photograph.jpg");
		photo.put("hash", "");
		credentialData.put("photo", Collections.singletonList(photo));

		request.put("credential_data", Collections.singletonList(credentialData));
		return request;
	}

	private String toUpper(String value) {
		return value == null ? null : value.toUpperCase();
	}

	private String toGenderCode(String rawGender) {
		if (rawGender == null || rawGender.isEmpty()) return "";
		String upper = rawGender.trim().toUpperCase();
		if (upper.startsWith("M")) return "M";
		if (upper.startsWith("F")) return "F";
		return rawGender;
	}

	/*
	 * (non-Javadoc)
	 *
	 * @see io.vertx.core.AbstractVerticle#start()
	 */
	@Override
	public void start() {
		router.setRoute(this.postUrl(getVertx(), 
				MessageBusAddress.PRINTING_BUS_IN, MessageBusAddress.PRINTING_BUS_OUT));
		this.createServer(router.getRouter(), getPort());
	}

	public String generatePin() {
		if (sr == null)
			instantiate();
		int randomInteger = sr.nextInt(max - min) + min;
		return String.valueOf(randomInteger);
	}

	@SuppressWarnings("unchecked")
	private String getVid(String uin) throws ApisResourceAccessException, VidNotAvailableException {
		List<String> pathsegments = new ArrayList<>();
		pathsegments.add(uin);
		String vid = null;

		VidsInfosDTO vidsInfosDTO;

		regProcLogger.debug(LoggerFileConstant.SESSIONID.toString(), LoggerFileConstant.REGISTRATIONID.toString(), "",
				"PrintServiceImpl::getVid():: get GETVIDSBYUIN service call started with request data : "
		);

		vidsInfosDTO =  (VidsInfosDTO) restClientService.getApi(ApiName.GETVIDSBYUIN,
				pathsegments, "", "", VidsInfosDTO.class);
	
		if (vidsInfosDTO.getErrors() != null && !vidsInfosDTO.getErrors().isEmpty()) {
			ServiceError error = vidsInfosDTO.getErrors().get(0);
			throw new VidNotAvailableException(PlatformErrorMessages.RPR_PRT_VID_NOT_AVAILABLE_EXCEPTION.getCode(),
					error.getMessage());

		} else {
			if(vidsInfosDTO.getResponse()!=null && !vidsInfosDTO.getResponse().isEmpty()) {
				for (VidInfoDTO VidInfoDTO : vidsInfosDTO.getResponse()) {
					if (VidType.PERPETUAL.name().equalsIgnoreCase(VidInfoDTO.getVidType())) {
						vid = VidInfoDTO.getVid();
						break;
					}
				}
				if (vid == null) {
					throw new VidNotAvailableException(
							PlatformErrorMessages.RPR_PRT_VID_NOT_AVAILABLE_EXCEPTION.getCode(),
							PlatformErrorMessages.RPR_PRT_VID_NOT_AVAILABLE_EXCEPTION.getMessage());
				}
				regProcLogger.debug(LoggerFileConstant.SESSIONID.toString(),
						LoggerFileConstant.REGISTRATIONID.toString(), "",
						"PrintServiceImpl::getVid():: get GETVIDSBYUIN service call ended successfully");

			}else {
				throw new VidNotAvailableException(PlatformErrorMessages.RPR_PRT_VID_NOT_AVAILABLE_EXCEPTION.getCode(),
						PlatformErrorMessages.RPR_PRT_VID_NOT_AVAILABLE_EXCEPTION.getMessage());
			}
			
		}

		return vid;
	}
	
	private void updateErrorFlags(InternalRegistrationStatusDto registrationStatusDto, MessageDTO object) {
		object.setInternalError(true);
		if (registrationStatusDto.getLatestTransactionStatusCode()
				.equalsIgnoreCase(RegistrationTransactionStatusCode.REPROCESS.toString())) {
			object.setIsValid(true);
		} else {
			object.setIsValid(false);
		}
	}

	@Scheduled(fixedDelayString = "${mosip.regproc.printstage.pingeneration.refresh.millisecs:1800000}",
			initialDelayString = "${mosip.regproc.printstage.pingeneration.refresh.delay-on-startup.millisecs:5000}")
	private void instantiate() {
		regProcLogger.debug("Instantiating SecureRandom for credential pin generation............");
		try {
			sr = SecureRandom.getInstance("SHA1PRNG");
		} catch (NoSuchAlgorithmException e) {
			regProcLogger.error("Could not instantiate SecureRandom for credential pin generation", e);
		}
	}
}