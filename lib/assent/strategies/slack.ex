defmodule Assent.Strategy.Slack do
  @moduledoc """
  Slack OpenID Connect strategy.

  The Slack user endpoint does not provide data on email verification, email is
  considered unverified.

  See `Assent.Strategy.OIDC` for more.

  ## Usage

      config = [
        client_id: "REPLACE_WITH_CLIENT_ID",
        client_secret: "REPLACE_WITH_CLIENT_SECRET",
        redirect_uri: "http://localhost:4000/auth/callback"
      ]
  """
  use Assent.Strategy.OIDC.Base

  @impl true
  def default_config(config) do
    [
      base_url: "https://slack.com",
      authorization_params: [scope: "email profile"] ++ team_id(config),
      client_authentication_method: :client_secret_post
    ]
  end

  # Remove in next minor or major release
  defp team_id(config) do
    case Keyword.fetch(config, :team_id) do
      {:ok, team_id} ->
        IO.warn(
          "The :team_id option is deprecated and will be removed in a later release. Set authorization_params with the team hint instead: authorization_params: [scope: \"email profile\", team: TEAM_ID]"
        )

        [team: team_id]

      :error ->
        []
    end
  end
end
