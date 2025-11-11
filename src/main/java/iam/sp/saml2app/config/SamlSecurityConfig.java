package iam.sp.saml2app.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.convert.converter.Converter;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.saml2.core.Saml2X509Credential;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistration;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistrationRepository;
import org.springframework.security.saml2.provider.service.registration.InMemoryRelyingPartyRegistrationRepository;
import org.springframework.security.saml2.provider.service.registration.Saml2MessageBinding;
import org.springframework.security.web.SecurityFilterChain;

import java.io.File;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPrivateKey;
import java.util.UUID;

// NOTE: You would normally load these properties from application.properties
// For simplicity, they are hardcoded here.
// CAS IdP details (replace with your actual CAS data)
public class SamlSecurityConfig {

    // --- SAML CONFIGURATION CONSTANTS (Adjust these for your environment) ---
    private static final String IDP_ENTITY_ID = "https://your.cas.server/cas/saml/idp"; // CAS's unique IdP ID
    private static final String IDP_SSO_URL = "https://your.cas.server/cas/login"; // CAS SSO endpoint
    private static final String SP_ENTITY_ID = "https://localhost:8080/saml2/service-provider/my-app"; // Your client's unique SP ID
    private static final String IDP_SIGNING_CERT_PATH = "classpath:cas-idp-signing.cer"; // CAS's public signing certificate

    // --- CLIENT KEYSTORE DETAILS (Your application's key) ---
    private static final String KEY_STORE_PATH = "saml-keystore.p12";
    private static final String KEY_STORE_PASSWORD = "yourpassword";
    private static final String KEY_ALIAS = "samlclient";
    private static final String KEY_PASSWORD = "yourpassword";


    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http
            // 1. Configure Authorization Rules
            .authorizeHttpRequests(authorize -> authorize
                .requestMatchers("/").permitAll()
                .anyRequest().authenticated()
            )
            // 2. Configure SAML 2.0 Login
            .saml2Login(saml2 -> saml2
                // Use the configured RelyingPartyRegistrationRepository to find the IdP
                .relyingPartyRegistrationRepository(relyingPartyRegistrationRepository())
            )
            // 3. Configure SAML 2.0 Logout
            .saml2Logout(saml2 -> saml2
                .logoutUrl("/saml/logout") // Your client's logout endpoint
            );

        return http.build();
    }

    // --- Identity Provider (IdP) Metadata Configuration ---
    
    @Bean
    public RelyingPartyRegistrationRepository relyingPartyRegistrationRepository() {
        // 1. Load the client's (SP) signing/decryption key pair from the keystore
        RelyingPartyRegistration.Builder builder = loadSpKeys();
        
        // 2. Add the Identity Provider (CAS) details
        RelyingPartyRegistration relyingPartyRegistration = builder
            .registrationId("cas-server") // Unique ID for this IdP entry
            .entityId(SP_ENTITY_ID) 
            
            // --- IDP Details (CAS Server) ---
            .assertingPartyDetails(party -> party
                .entityId(IDP_ENTITY_ID) // CAS's entity ID
                .singleSignOnServiceLocation(IDP_SSO_URL) // CAS's SSO login URL
                // Use HTTP POST binding for SSO (common for CAS)
                .singleSignOnServiceBinding(Saml2MessageBinding.POST) 
                
                // Load CAS's public certificate to verify SAML assertion signatures
                .verificationX509Credentials(credentials -> credentials.add(
                    Saml2X509Credential.verification(loadIdpCertificate())
                ))
            )
            .build();

        return new InMemoryRelyingPartyRegistrationRepository(relyingPartyRegistration);
    }

    // --- Helper Methods to Load Credentials ---

    /**
     * Loads the CAS IdP public certificate for verifying signatures.
     */
    private X509Certificate loadIdpCertificate() {
        try {
            // This is a placeholder; in a real app, load from a file or external URL
            File certFile = new File(IDP_SIGNING_CERT_PATH.replace("classpath:", "src/main/resources/"));
            // Implementation to load X509Certificate from file...
            
            // *** NOTE: You must provide a proper method to load the X509Certificate 
            // from the file path defined in IDP_SIGNING_CERT_PATH ***
            
            // For a quick local test, you might substitute this with a mock or simplified loader 
            // if you are absolutely sure of your CAS server's certificate.
            throw new IllegalStateException("Certificate loading implementation missing.");

        } catch (Exception e) {
            throw new RuntimeException("Failed to load CAS IdP certificate.", e);
        }
    }

    /**
     * Loads the client's (SP) private key and certificate for signing and decryption.
     */
    private RelyingPartyRegistration.Builder loadSpKeys() {
        try {
            // Load the P12 Key Store file
            KeyStore keyStore = KeyStore.getInstance("PKCS12");
            keyStore.load(getClass().getClassLoader().getResourceAsStream(KEY_STORE_PATH), KEY_STORE_PASSWORD.toCharArray());

            // Extract the private key
            RSAPrivateKey privateKey = (RSAPrivateKey) keyStore.getKey(KEY_ALIAS, KEY_PASSWORD.toCharArray());
            
            // Extract the public certificate
            X509Certificate certificate = (X509Certificate) keyStore.getCertificate(KEY_ALIAS);

            // Create the builder and add the credentials
            return RelyingPartyRegistration.withRegistrationId(UUID.randomUUID().toString())
                .signingX509Credentials(c -> c.add(Saml2X509Credential.signing(privateKey, certificate)))
                .decryptionX509Credentials(c -> c.add(Saml2X509Credential.decryption(privateKey, certificate)));

        } catch (Exception e) {
            throw new IllegalStateException("Failed to load SP KeyStore credentials. Ensure " + KEY_STORE_PATH + " exists.", e);
        }
    }
}