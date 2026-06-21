/*
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License.  You may obtain a copy of the License at
 *
 *   https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */
package org.apache.accumulo.shell;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.io.FileDescriptor;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;

import org.jline.reader.LineReader;
import org.jline.reader.LineReaderBuilder;
import org.jline.terminal.Size;
import org.jline.terminal.Terminal;
import org.jline.terminal.impl.DumbTerminal;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.beust.jcommander.JCommander;

/**
 * Reproduction of GHSA-hp5w-w29m-vg63: Authentication Bypass in Shell.config().
 *
 * <h2>Vulnerability</h2>
 * <p>
 * The Shell.config() method creates an AccumuloClient via
 * {@code Accumulo.newClient().from(clientProperties).as(principal, token).build()} but never calls
 * {@code authenticateUser()} to verify credentials against the server. Because the AccumuloClient
 * uses lazy/deferred ZooKeeper connections, the {@code build()} call succeeds even with completely
 * invalid credentials (wrong password, non-existent instance, unreachable ZooKeeper). The shell
 * session is then established without any authentication check.
 * </p>
 *
 * <h2>Impact</h2>
 * <p>
 * Any username/password combination (including invalid ones) successfully establishes a shell
 * session. Subsequent commands will fail when they try to use the unauthenticated client, but the
 * session itself is established, bypassing the initial authentication gate.
 * </p>
 *
 * <h2>How to run</h2>
 *
 * <pre>
 *   mvn -pl :accumulo-shell -am test -Dtest=ShellAuthBypassTest -DfailIfNoTests=false
 * </pre>
 *
 * <h2>Evidence</h2>
 * <p>
 * The test {@link #testConfigRejectsInvalidCredentials()} creates a shell with completely
 * invalid credentials (wrong password, non-existent ZooKeeper/instance) and verifies that
 * {@code config()} returns {@code false}. With the fix applied (restoring the
 * {@code authenticateUser(accumuloClient, token)} call after client creation), the authentication
 * check tries to connect to the server, fails, and config() correctly returns false, rejecting
 * the unauthenticated session.
 * </p>
 *
 * <h2>Fix</h2>
 * <p>
 * Add {@code authenticateUser(accumuloClient, token)} call after
 * {@code Accumulo.newClient()...build()} in {@code config()}. See:
 * <a href="https://github.com/apache/accumulo/pull/3440">PR #3440</a>
 * </p>
 *
 * @see <a href="https://github.com/advisories/GHSA-hp5w-w29m-vg63">GHSA-hp5w-w29m-vg63</a>
 */
public class ShellAuthBypassTest {

  public static class TestOutputStream extends OutputStream {
    StringBuilder sb = new StringBuilder();

    @Override
    public void write(int b) throws IOException {
      sb.append((char) (0xff & b));
    }

    public String get() {
      return sb.toString();
    }

    public void clear() {
      sb.setLength(0);
    }
  }

  private TestOutputStream output;
  private Shell shell;
  private PrintStream originalOut;
  private Path configFile;

  @BeforeEach
  public void setUp() throws Exception {
    originalOut = System.out;
    output = new TestOutputStream();
    System.setOut(new PrintStream(output));

    // Create a client properties file with completely invalid credentials.
    // The instance doesn't exist, the ZooKeeper is unreachable, and the password is wrong.
    configFile = Files.createTempFile("accumulo-auth-bypass-test", ".properties");
    Files.writeString(configFile,
        String.join("\n", "instance.name=nonexistent-instance",
            "instance.zookeepers=localhost:99999", "auth.type=password", "auth.principal=root",
            "auth.token=COMPLETELY_WRONG_PASSWORD"));

    Terminal terminal = new DumbTerminal(new FileInputStream(FileDescriptor.in), output);
    terminal.setSize(new Size(80, 24));
    LineReader reader = LineReaderBuilder.builder().terminal(terminal).build();
    shell = new Shell(reader);
    shell.setLogErrorsToConsole();
  }

  @AfterEach
  public void tearDown() throws Exception {
    if (shell != null) {
      shell.shutdown();
    }
    output.clear();
    System.setOut(originalOut);
    Files.deleteIfExists(configFile);
  }

  /**
   * Verifies the fix for GHSA-hp5w-w29m-vg63: config() must reject invalid credentials.
   *
   * <p>
   * Previously, Shell.config() did not call authenticateUser() after creating the AccumuloClient.
   * Since the client uses lazy ZooKeeper connections, build() succeeded even with invalid
   * credentials, and config() returned true, establishing an unauthenticated shell session.
   * </p>
   *
   * <p>
   * With the fix (restoring {@code authenticateUser(accumuloClient, token)} after client creation),
   * config() returns false because authenticateUser() tries to connect to the server and throws an
   * exception when it fails.
   * </p>
   */
  @Test
  public void testConfigRejectsInvalidCredentials() throws Exception {
    ShellOptionsJC options = new ShellOptionsJC();
    JCommander jc = new JCommander(options);
    jc.parse("--config-file", configFile.toString());

    // With the fix applied, authenticateUser() is called after building the client.
    // It tries to verify credentials against the server and fails because the
    // ZooKeeper/instance is unreachable, causing config() to return false.
    boolean configResult = shell.config(jc, options);

    // FIX VERIFICATION: config() must reject invalid credentials.
    // Before the fix, this would return true (auth bypass). After the fix,
    // authenticateUser() throws an exception caught by the try/catch, returning false.
    assertFalse(configResult,
        "Fix verification: config() should return false with invalid credentials because "
            + "authenticateUser() is now called and fails against the unreachable server.");

    // Verify that no client context was established
    assertNull(shell.getContext(),
        "Shell context should not be set when credentials are invalid (fix applied).");
  }
}
