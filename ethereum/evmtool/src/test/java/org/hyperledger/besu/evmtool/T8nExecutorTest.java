/*
 * Copyright contributors to Hyperledger Besu.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with
 * the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on
 * an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations under the License.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
package org.hyperledger.besu.evmtool;

import static org.assertj.core.api.Assertions.assertThat;

import org.hyperledger.besu.ethereum.core.Transaction;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.util.ArrayList;
import java.util.List;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.Test;

class T8nExecutorTest {
  private static final String SIGNED_FRONTIER_TRANSACTION =
      "0xf862800a850a00000000940f572e5295c57f15886f9b263e2f6d2d6c7b5ec680801ba0be56d61b678ad2c41b294c70b5213913b9a6f17753ba7aadc171c9a2474f66a8a04814800401028ca339e8af9f4a6253bddd3f9df8f1dc6da275d19862e9f28642";

  @Test
  void extractsTransactionFromCamelCaseTxBytes() {
    ObjectNode txNode = new ObjectMapper().createObjectNode();
    txNode.put("txBytes", SIGNED_FRONTIER_TRANSACTION);

    List<Transaction> transactions = new ArrayList<>();
    List<T8nExecutor.RejectedTransaction> rejections = new ArrayList<>();
    T8nExecutor.extractTransactions(
        new PrintWriter(new StringWriter()),
        List.<JsonNode>of(txNode).iterator(),
        transactions,
        rejections);

    assertThat(transactions).hasSize(1);
    assertThat(rejections).isEmpty();
  }
}
