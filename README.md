# Digital Credentials Verifier

Java library for verifying digital credentials.

## Requirements

* Java 17
* Maven 3.8+

## Installation

## Build from source

Clone repository and install into local Maven repository:

```bash
mvn clean install
```

After that, artifact will be available in:

```
~/.m2/repository/nl/trusttech/digital-credentials-verifier/
```
### Add dependency to you project

```xml
<dependency>
    <groupId>nl.trusttech</groupId>
    <artifactId>digital-credentials-verifier</artifactId>
    <version>1.0.0</version>
</dependency>
```

## Publishing to Maven Central

The project is configured to publish to the [Central Portal](https://central.sonatype.com)
via the `central-publishing-maven-plugin`, with artifacts signed by `maven-gpg-plugin`.

### Prerequisites

1. **Central Portal credentials** in `~/.m2/settings.xml`. The server `id` must match
   `publishingServerId` (`central`) in `pom.xml`:

   ```xml
   <settings>
     <servers>
       <server>
         <id>central</id>
         <username>YOUR_TOKEN_USERNAME</username>
         <password>YOUR_TOKEN_PASSWORD</password>
       </server>
     </servers>
   </settings>
   ```

   Generate the token at https://central.sonatype.com → *Account* → *Generate User Token*.

2. **A published GPG key** used to sign the artifacts:

   ```bash
   gpg --list-secret-keys                                        # verify a key exists
   gpg --keyserver keyserver.ubuntu.com --send-keys YOUR_KEY_ID  # publish it (once)
   ```

### Release steps

1. Set a new release `version` in `pom.xml` (must not be `-SNAPSHOT`, and a version
   already published to Central cannot be re-uploaded).

2. Build, sign and upload the bundle:

   ```bash
   mvn clean deploy
   ```

   If GPG prompts for a passphrase, pass it explicitly:

   ```bash
   mvn clean deploy -Dgpg.passphrase=YOUR_PASSPHRASE
   ```

3. Go to https://central.sonatype.com → *Deployments*, wait for validation to pass,
   and click **Publish** to release the version to Maven Central.