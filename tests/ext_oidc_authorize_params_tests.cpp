// Copyright (c) 2026.  NetFoundry Inc
//
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#include "catch2_includes.hpp"

#include <cstring>
#include <string>

#include <json-c/json.h>
#include <uv.h>

#include "ext_oidc.h"

// The authorize URL the browser opens carries the authorize parameters from the external JWT signer config.
// A parameter the SDK sets itself keeps the SDK value.
TEST_CASE("ext-oidc: authorize request carries the signer authorize parameters", "[ext-oidc]") {
    uv_loop_t loop;
    REQUIRE(uv_loop_init(&loop) == 0);

    // the signer as the controller returns it from the client API
    const char *json = R"({
        "id": "signer", "name": "signer", "clientId": "client",
        "externalAuthUrl": "http://127.0.0.1:1", "targetToken": "ACCESS",
        "authorizeParams": {"access_type": "offline", "Client_ID": "other"}
    })";
    ziti_jwt_signer cfg{};
    REQUIRE(parse_ziti_jwt_signer(&cfg, json, strlen(json)) > 0);

    ext_oidc_client_t clt{};
    REQUIRE(ext_oidc_client_init(&loop, &clt, &cfg) == 0);
    free_ziti_jwt_signer(&cfg);

    json_object *config = json_object_new_object();
    json_object_object_add(config, "authorization_endpoint", json_object_new_string("http://127.0.0.1:1/authorize"));
    json_object_object_add(config, "token_endpoint", json_object_new_string("http://127.0.0.1:1/token"));
    clt.config = config;

    static std::string link;
    link.clear();
    ext_oidc_client_set_link_cb(&clt, [](ext_oidc_client_t *, const char *url, void *) { link = url; }, nullptr);

    REQUIRE(ext_oidc_client_start(&clt, [](ext_oidc_client_t *, enum ext_oidc_status, const void *) {}) == 0);
    REQUIRE(ext_oidc_client_close(&clt, [](ext_oidc_client_t *) {}) == 0);
    uv_run(&loop, UV_RUN_DEFAULT);
    CHECK(uv_loop_close(&loop) == 0);

    CHECK(link.find("&access_type=offline") != std::string::npos);
    CHECK(link.find("client_id=client") != std::string::npos);
    CHECK(link.find("Client_ID=other") == std::string::npos);
}
