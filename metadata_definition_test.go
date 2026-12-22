package oid4vci

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestMetadataCredentialDefinitionRoundTrip(t *testing.T) {
	const document = `{
		"credential_issuer":"https://issuer.example",
		"credential_endpoint":"https://issuer.example/credential",
		"credential_configurations_supported":{
			"certificate":{"format":"jwt_vc_json","credential_definition":{"type":["VerifiableCredential","Certificate"]}},
			"badge":{"format":"ldp_vc","credential_definition":{"@context":["https://www.w3.org/ns/credentials/v2",{"name":"https://example.org/name"}],"type":["VerifiableCredential","Badge"]}},
			"member":{"format":"dc+sd-jwt","vct":"urn:example:member"},
			"licence":{"format":"mso_mdoc","doctype":"org.iso.18013.5.1.mDL","credential_signing_alg_values_supported":[-7,-8]}
		}
	}`
	md, err := DecodeMetadata([]byte(document))
	if err != nil {
		t.Fatal(err)
	}
	got, err := json.Marshal(md)
	if err != nil {
		t.Fatal(err)
	}
	var before, after any
	if err := json.Unmarshal([]byte(document), &before); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(got, &after); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("mixed issuer metadata changed on round trip: %s", got)
	}
}

func TestMetadataAmbiguousCredentialDefinition(t *testing.T) {
	for _, fields := range []string{
		`"credential_definition":{"type":["A"],"type":["B"]}`,
		`"credential_definition":{},"credential_definition":{}`,
		`"Credential_Definition":{}`,
	} {
		doc := `{"credential_issuer":"https://issuer.example","credential_endpoint":"https://issuer.example/credential","credential_configurations_supported":{"vc":{"format":"jwt_vc_json",` + fields + `}}}`
		if _, err := DecodeMetadata([]byte(doc)); err == nil {
			t.Errorf("accepted ambiguous definition: %s", fields)
		}
	}
}
