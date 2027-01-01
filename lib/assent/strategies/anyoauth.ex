defmodule Assent.Strategy.AnyOAuth do
  @moduledoc """
  AnyOAuth OAuth 2.0 strategy.

  AnyOAuth is a multi-provider sign-in API. It handles the authorization
  request with PKCE (S256) against the chosen upstream provider, exchanges the
  authorization code for an AnyOAuth profile token, and returns a normalized
  profile with `subject`, `name`, `username`, `email`, `emailVerified`, and
  `avatarUrl`.

  ## Configuration

    * `:provider` - the upstream provider to sign in with, one of `"google"`,
      `"github"`, or `"email"`, optional, defaults to `"google"`. The provider
      must be enabled for the AnyOAuth project.

    * `:authorization_params` - the authorization parameters. It defaults to
      `[scope: "profile", provider: provider]`. If you override it, include
      `:provider` unless you rely on the AnyOAuth project's default provider.

  See `Assent.Strategy.OAuth2` for more.

  ## Usage

      config = [
        client_id: "REPLACE_WITH_CLIENT_ID",
        client_secret: "REPLACE_WITH_CLIENT_SECRET",
        redirect_uri: "http://localhost:4000/auth/callback"
      ]

  To sign in with GitHub instead of Google:

      config = [
        client_id: "REPLACE_WITH_CLIENT_ID",
        client_secret: "REPLACE_WITH_CLIENT_SECRET",
        redirect_uri: "http://localhost:4000/auth/callback",
        provider: "github"
      ]
  """
  use Assent.Strategy.OAuth2.Base

  alias Assent.Strategy.OAuth2

  @impl true
  def default_config(config) do
    provider = Keyword.get(config, :provider, "google")

    [
      base_url: "https://api.anyoauth.com",
      authorize_url: "https://api.anyoauth.com/authorize",
      token_url: "https://api.anyoauth.com/v1/token",
      user_url: "/v1/profile",
      authorization_params: [scope: "profile", provider: provider],
      code_verifier: true,
      client_authentication_method: :client_secret_post
    ]
  end

  @impl true
  def normalize(_config, user) do
    with {:ok, subject} <- fetch_subject(user) do
      {:ok,
       %{
         "sub" => subject,
         "name" => user["name"],
         "preferred_username" => user["username"],
         "email" => user["email"],
         "email_verified" => user["emailVerified"],
         "picture" => user["avatarUrl"]
       }}
    end
  end

  @impl true
  def fetch_user(config, token) do
    OAuth2.fetch_user(config, token, [], [{"accept", "application/json"}])
  end

  defp fetch_subject(%{"subject" => subject}) when is_binary(subject) do
    if String.trim(subject) == "" do
      {:error,
       ArgumentError.exception(
         "expected \"subject\" in AnyOAuth profile to be a non-empty string"
       )}
    else
      {:ok, subject}
    end
  end

  defp fetch_subject(user) do
    {:error, Assent.MissingParamError.exception(key: "subject", params: user, source: :params)}
  end
end
