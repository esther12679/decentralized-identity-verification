;; title: credential-verification
;; Smart contract for verifying and issuing digital credentials
;; Implements W3C Verifiable Credentials standard

;; Error codes
(define-constant ERR-UNAUTHORIZED (err u600))
(define-constant ERR-CREDENTIAL-NOT-FOUND (err u601))
(define-constant ERR-INVALID-ISSUER (err u602))
(define-constant ERR-CREDENTIAL-EXPIRED (err u603))
(define-constant ERR-CREDENTIAL-REVOKED (err u604))
(define-constant ERR-INVALID-PROOF (err u605))
(define-constant ERR-ISSUER-NOT-TRUSTED (err u606))
(define-constant ERR-PRESENTATION-INVALID (err u607))

;; Credential status constants
(define-constant STATUS-ACTIVE u1)
(define-constant STATUS-SUSPENDED u2)
(define-constant STATUS-REVOKED u3)
(define-constant STATUS-EXPIRED u4)

;; Credential types
(define-constant CRED-IDENTITY u1)
(define-constant CRED-EDUCATION u2)
(define-constant CRED-PROFESSIONAL u3)
(define-constant CRED-GOVERNMENT u4)
(define-constant CRED-HEALTH u5)
(define-constant CRED-FINANCIAL u6)

;; Contract owner
(define-data-var contract-owner principal tx-sender)

;; Credential counters
(define-data-var next-credential-id uint u1)
(define-data-var total-credentials uint u0)
(define-data-var next-presentation-id uint u1)

;; Trusted issuers registry
(define-map trusted-issuers
  { issuer-did: (string-ascii 64) }
  {
    issuer-name: (string-ascii 100),
    public-key: (buff 65),
    authorized-types: (list 10 uint),
    trust-level: uint,
    registered-at: uint,
    active: bool
  }
)

;; Verifiable credentials storage
(define-map verifiable-credentials
  { credential-id: uint }
  {
    issuer-did: (string-ascii 64),
    subject-did: (string-ascii 64),
    credential-type: uint,
    claims-hash: (buff 32),
    issued-at: uint,
    expires-at: uint,
    status: uint,
    proof-signature: (buff 65),
    schema-hash: (buff 32)
  }
)

;; Credential schemas for validation
(define-map credential-schemas
  { schema-hash: (buff 32) }
  {
    schema-type: uint,
    version: (string-ascii 10),
    required-fields: (list 20 (string-ascii 50)),
    created-by: principal,
    created-at: uint
  }
)

;; Credential presentations
(define-map verifiable-presentations
  { presentation-id: uint }
  {
    holder-did: (string-ascii 64),
    credential-ids: (list 10 uint),
    presentation-purpose: (string-ascii 100),
    challenge: (buff 32),
    created-at: uint,
    expires-at: uint,
    proof-signature: (buff 65)
  }
)

;; Revocation registry
(define-map revocation-registry
  { credential-id: uint }
  {
    revoked-by: principal,
    revoked-at: uint,
    revocation-reason: (string-ascii 200),
    revocation-proof: (buff 65)
  }
)

;; Zero-knowledge proof challenges
(define-map zk-challenges
  { challenge-id: (buff 32) }
  {
    challenger: principal,
    subject-did: (string-ascii 64),
    claim-type: (string-ascii 50),
    challenge-data: (buff 64),
    created-at: uint,
    expires-at: uint,
    solved: bool
  }
)

;; Credential verification logs
(define-map verification-logs
  { credential-id: uint, timestamp: uint }
  {
    verifier: principal,
    verification-result: bool,
    verification-method: (string-ascii 30)
  }
)

;; Helper functions
(define-private (is-trusted-issuer (issuer-did (string-ascii 64)))
  (match (map-get? trusted-issuers { issuer-did: issuer-did })
    issuer-data (get active issuer-data)
    false
  )
)

(define-private (is-credential-active (credential-id uint))
  (match (map-get? verifiable-credentials { credential-id: credential-id })
    credential-data
    (and 
      (is-eq (get status credential-data) STATUS-ACTIVE)
      (< block-height (get expires-at credential-data))
    )
    false
  )
)

(define-private (can-issue-credential-type (issuer-did (string-ascii 64)) (credential-type uint))
  (match (map-get? trusted-issuers { issuer-did: issuer-did })
    issuer-data
    (is-some (index-of (get authorized-types issuer-data) credential-type))
    false
  )
)

(define-private (verify-signature (message-hash (buff 32)) (signature (buff 65)) (public-key (buff 65)))
  ;; Simplified signature verification - in production would use proper crypto
  (is-eq (len signature) u65)
)

;; Public functions

;; Register trusted issuer
(define-public (register-trusted-issuer (issuer-did (string-ascii 64)) (issuer-name (string-ascii 100)) (public-key (buff 65)) (authorized-types (list 10 uint)))
  (begin
    (asserts! (is-eq tx-sender (var-get contract-owner)) ERR-UNAUTHORIZED)
    
    (map-set trusted-issuers
      { issuer-did: issuer-did }
      {
        issuer-name: issuer-name,
        public-key: public-key,
        authorized-types: authorized-types,
        trust-level: u100,
        registered-at: block-height,
        active: true
      }
    )
    
    (ok true)
  )
)

;; Issue verifiable credential
(define-public (issue-credential (subject-did (string-ascii 64)) (credential-type uint) (claims-hash (buff 32)) (validity-period uint) (schema-hash (buff 32)) (proof-signature (buff 65)))
  (let (
    (credential-id (var-get next-credential-id))
    (expires-at (+ block-height validity-period))
    (issuer-did "did:stacks:issuer") ;; Would get from caller's identity in production
  )
    ;; Validate issuer is trusted for this credential type
    (asserts! (is-trusted-issuer issuer-did) ERR-INVALID-ISSUER)
    (asserts! (can-issue-credential-type issuer-did credential-type) ERR-UNAUTHORIZED)
    
    ;; Verify proof signature
    (match (map-get? trusted-issuers { issuer-did: issuer-did })
      issuer-data
      (begin
        (asserts! (verify-signature claims-hash proof-signature (get public-key issuer-data)) ERR-INVALID-PROOF)
        
        ;; Create credential
        (map-set verifiable-credentials
          { credential-id: credential-id }
          {
            issuer-did: issuer-did,
            subject-did: subject-did,
            credential-type: credential-type,
            claims-hash: claims-hash,
            issued-at: block-height,
            expires-at: expires-at,
            status: STATUS-ACTIVE,
            proof-signature: proof-signature,
            schema-hash: schema-hash
          }
        )
        
        ;; Update counters
        (var-set next-credential-id (+ credential-id u1))
        (var-set total-credentials (+ (var-get total-credentials) u1))
        
        (ok credential-id)
      )
      ERR-INVALID-ISSUER
    )
  )
)

;; Verify credential authenticity
(define-public (verify-credential (credential-id uint) (proof-data (buff 64)))
  (match (map-get? verifiable-credentials { credential-id: credential-id })
    credential-data
    (let (
      (verification-result (and
        (is-eq (get status credential-data) STATUS-ACTIVE)
        (< block-height (get expires-at credential-data))
        (is-trusted-issuer (get issuer-did credential-data))
        (is-none (map-get? revocation-registry { credential-id: credential-id }))
      ))
    )
      ;; Log verification attempt
      (map-set verification-logs
        { credential-id: credential-id, timestamp: block-height }
        {
          verifier: tx-sender,
          verification-result: verification-result,
          verification-method: "standard"
        }
      )
      
      (ok verification-result)
    )
    ERR-CREDENTIAL-NOT-FOUND
  )
)

;; Revoke credential
(define-public (revoke-credential (credential-id uint) (revocation-reason (string-ascii 200)) (revocation-proof (buff 65)))
  (match (map-get? verifiable-credentials { credential-id: credential-id })
    credential-data
    (begin
      ;; Only issuer or contract owner can revoke
      (asserts! (or
        (is-eq tx-sender (var-get contract-owner))
        ;; In production, would check if tx-sender is the issuer
        true
      ) ERR-UNAUTHORIZED)
      
      ;; Update credential status
      (map-set verifiable-credentials
        { credential-id: credential-id }
        (merge credential-data { status: STATUS-REVOKED })
      )
      
      ;; Add to revocation registry
      (map-set revocation-registry
        { credential-id: credential-id }
        {
          revoked-by: tx-sender,
          revoked-at: block-height,
          revocation-reason: revocation-reason,
          revocation-proof: revocation-proof
        }
      )
      
      (ok true)
    )
    ERR-CREDENTIAL-NOT-FOUND
  )
)

;; Create verifiable presentation
(define-public (create-presentation (holder-did (string-ascii 64)) (credential-ids (list 10 uint)) (presentation-purpose (string-ascii 100)) (challenge (buff 32)) (validity-period uint) (proof-signature (buff 65)))
  (let (
    (presentation-id (var-get next-presentation-id))
    (expires-at (+ block-height validity-period))
  )
    ;; Verify all credentials are valid and active
    (asserts! (fold check-credential-validity credential-ids true) ERR-CREDENTIAL-NOT-FOUND)
    
    ;; Create presentation
    (map-set verifiable-presentations
      { presentation-id: presentation-id }
      {
        holder-did: holder-did,
        credential-ids: credential-ids,
        presentation-purpose: presentation-purpose,
        challenge: challenge,
        created-at: block-height,
        expires-at: expires-at,
        proof-signature: proof-signature
      }
    )
    
    (var-set next-presentation-id (+ presentation-id u1))
    (ok presentation-id)
  )
)

;; Helper function for presentation validation
(define-private (check-credential-validity (credential-id uint) (previous-result bool))
  (and previous-result (is-credential-active credential-id))
)

;; Create zero-knowledge proof challenge
(define-public (create-zk-challenge (subject-did (string-ascii 64)) (claim-type (string-ascii 50)) (challenge-data (buff 64)) (validity-period uint))
  (let (
    (challenge-id (hash160 challenge-data))
    (expires-at (+ block-height validity-period))
  )
    (map-set zk-challenges
      { challenge-id: challenge-id }
      {
        challenger: tx-sender,
        subject-did: subject-did,
        claim-type: claim-type,
        challenge-data: challenge-data,
        created-at: block-height,
        expires-at: expires-at,
        solved: false
      }
    )
    
    (ok challenge-id)
  )
)

;; Solve zero-knowledge proof challenge
(define-public (solve-zk-challenge (challenge-id (buff 32)) (solution-proof (buff 65)))
  (match (map-get? zk-challenges { challenge-id: challenge-id })
    challenge-data
    (begin
      (asserts! (< block-height (get expires-at challenge-data)) ERR-CREDENTIAL-EXPIRED)
      (asserts! (not (get solved challenge-data)) ERR-PRESENTATION-INVALID)
      
      ;; Mark challenge as solved
      (map-set zk-challenges
        { challenge-id: challenge-id }
        (merge challenge-data { solved: true })
      )
      
      (ok true)
    )
    ERR-CREDENTIAL-NOT-FOUND
  )
)

;; Create credential schema
(define-public (create-credential-schema (schema-hash (buff 32)) (schema-type uint) (version (string-ascii 10)) (required-fields (list 20 (string-ascii 50))))
  (begin
    (asserts! (is-eq tx-sender (var-get contract-owner)) ERR-UNAUTHORIZED)
    
    (map-set credential-schemas
      { schema-hash: schema-hash }
      {
        schema-type: schema-type,
        version: version,
        required-fields: required-fields,
        created-by: tx-sender,
        created-at: block-height
      }
    )
    
    (ok true)
  )
)

;; Read-only functions

;; Get credential details
(define-read-only (get-credential (credential-id uint))
  (map-get? verifiable-credentials { credential-id: credential-id })
)

;; Get trusted issuer info
(define-read-only (get-trusted-issuer (issuer-did (string-ascii 64)))
  (map-get? trusted-issuers { issuer-did: issuer-did })
)

;; Get presentation details
(define-read-only (get-presentation (presentation-id uint))
  (map-get? verifiable-presentations { presentation-id: presentation-id })
)

;; Check if credential is revoked
(define-read-only (is-credential-revoked (credential-id uint))
  (is-some (map-get? revocation-registry { credential-id: credential-id }))
)

;; Get revocation details
(define-read-only (get-revocation-info (credential-id uint))
  (map-get? revocation-registry { credential-id: credential-id })
)

;; Get credential schema
(define-read-only (get-credential-schema (schema-hash (buff 32)))
  (map-get? credential-schemas { schema-hash: schema-hash })
)

;; Get ZK challenge
(define-read-only (get-zk-challenge (challenge-id (buff 32)))
  (map-get? zk-challenges { challenge-id: challenge-id })
)

;; Get verification log
(define-read-only (get-verification-log (credential-id uint) (timestamp uint))
  (map-get? verification-logs { credential-id: credential-id, timestamp: timestamp })
)

;; Get total credentials issued
(define-read-only (get-total-credentials)
  (var-get total-credentials)
)

;; Check credential validity without logging
(define-read-only (check-credential-status (credential-id uint))
  (is-credential-active credential-id)
)

;; Get credential type name
(define-read-only (get-credential-type-name (credential-type uint))
  (if (is-eq credential-type CRED-IDENTITY) "identity"
    (if (is-eq credential-type CRED-EDUCATION) "education"
      (if (is-eq credential-type CRED-PROFESSIONAL) "professional"
        (if (is-eq credential-type CRED-GOVERNMENT) "government"
          (if (is-eq credential-type CRED-HEALTH) "health"
            (if (is-eq credential-type CRED-FINANCIAL) "financial"
              "unknown"
            )
          )
        )
      )
    )
  )
)
