# Test SQLGuard without private packages

A contributor checking a change to the query compiler needs only its public dependencies. This Cargo workspace runs the default SQLGuard tests and checks that an application can match each refusal category.

From the repository root, run the [core checks](../../README.md#check-the-core-without-credentials). The test output should include the SQLGuard integration tests and `callers_can_match_refusals_without_parsing_messages`. [How Cargo selects the tests](ARCHITECTURE.md)
