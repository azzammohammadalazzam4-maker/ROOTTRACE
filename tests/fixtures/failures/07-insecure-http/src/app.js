const endpoint = "http://api.acme-corp.test/v1/users";

function load() {
  return fetch(endpoint);
}

module.exports = load;
