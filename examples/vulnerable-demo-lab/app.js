// Deliberately unsafe demo file. All values are fake and invalid.
const config = {
  api_key: "sk_live_demo_1234567890abcdef",
  aws_access_key_id: "AKIAIOSFODNN7EXAMPLE",
  database_url: "postgres://demo_user:supersecret@demo-db.example.test:5432/app",
  jwt_secret: "demo-jwt-secret-do-not-use-123456",
};

function lookupCustomer(customer) {
  // Synthetic values used to test redaction.
  return {
    name: customer.name,
    bvn: "12345678901",
    nin: "11223344556",
    tin: "12345678-0001",
    account_number: "0123456789",
    phone: "08012345678",
  };
}

module.exports = { config, lookupCustomer };
