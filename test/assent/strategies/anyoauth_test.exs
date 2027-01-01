defmodule Assent.Strategy.AnyOAuthTest do
  use Assent.Test.OAuth2TestCase

  alias Assent.{MissingParamError, Strategy.AnyOAuth}
  alias Assent.Strategy.CallbackError

  # From https://anyoauth.com/docs (GET /v1/profile)
  @user_response %{
    "subject" => "sub_5f0c2e6a9b1d4c3e8a7f6b5d4c3e2f1a",
    "provider" => "google",
    "providerSubject" => "10769150350006150715113082367",
    "name" => "Jane Doe",
    "username" => "janedoe",
    "email" => "jane@example.com",
    "emailVerified" => true,
    "avatarUrl" => "https://lh3.googleusercontent.com/a/jane-doe"
  }
  @user %{
    "sub" => "sub_5f0c2e6a9b1d4c3e8a7f6b5d4c3e2f1a",
    "name" => "Jane Doe",
    "preferred_username" => "janedoe",
    "email" => "jane@example.com",
    "email_verified" => true,
    "picture" => "https://lh3.googleusercontent.com/a/jane-doe"
  }

  test "authorize_url/1", %{config: config} do
    assert {:ok, %{url: url, session_params: session_params}} = AnyOAuth.authorize_url(config)

    assert String.starts_with?(url, "https://api.anyoauth.com/authorize?")

    query_params = url |> URI.parse() |> Map.fetch!(:query) |> URI.decode_query()

    assert query_params == %{
             "client_id" => "id",
             "code_challenge" => session_params.code_challenge,
             "code_challenge_method" => "S256",
             "provider" => "google",
             "redirect_uri" => "http://localhost:4000/auth/callback",
             "response_type" => "code",
             "scope" => "profile",
             "state" => session_params.state
           }

    assert is_binary(session_params.code_verifier)
    assert String.length(session_params.code_verifier) == 128

    assert session_params.code_challenge ==
             Base.url_encode64(:crypto.hash(:sha256, session_params.code_verifier),
               padding: false
             )

    assert session_params.code_challenge_method == "S256"
    assert is_binary(session_params.state)
  end

  test "authorize_url/1 with `:provider` config", %{config: config} do
    config = Keyword.put(config, :provider, "github")

    assert {:ok, %{url: url}} = AnyOAuth.authorize_url(config)

    query_params = url |> URI.parse() |> Map.fetch!(:query) |> URI.decode_query()

    assert query_params["provider"] == "github"
    assert query_params["scope"] == "profile"
    assert query_params["code_challenge_method"] == "S256"
  end

  test "callback/2", %{config: config, callback_params: params} do
    {config, session_params} = authorize(config)

    parent = self()

    expect_oauth2_access_token_request(
      [
        uri: "/v1/token",
        params: %{
          "access_token" => "access_token",
          "token_type" => "Bearer",
          "expires_in" => 900,
          "scope" => "profile"
        }
      ],
      fn conn, token_params ->
        send(parent, {:token_params, token_params})

        assert Plug.Conn.get_req_header(conn, "content-type") == [
                 "application/x-www-form-urlencoded"
               ]

        assert token_params["grant_type"] == "authorization_code"
        assert token_params["code"] == "code_test_value"
        assert token_params["client_id"] == config[:client_id]
        assert token_params["client_secret"] == config[:client_secret]
        assert token_params["redirect_uri"] == config[:redirect_uri]
        refute Map.has_key?(token_params, "refresh_token")
      end
    )

    expect_oauth2_user_request(@user_response, [uri: "/v1/profile"], fn conn ->
      assert Plug.Conn.get_req_header(conn, "accept") == ["application/json"]
    end)

    params = Map.put(params, "state", session_params.state)

    assert {:ok, %{user: user, token: token}} = AnyOAuth.callback(config, params)
    assert user == @user
    assert token["access_token"] == "access_token"
    assert token["token_type"] == "Bearer"
    assert token["expires_in"] == 900
    assert token["scope"] == "profile"

    assert_received {:token_params, token_params}
    assert token_params["code_verifier"] == session_params.code_verifier
    assert token_params["client_id"] == config[:client_id]
    assert token_params["client_secret"] == config[:client_secret]
    assert token_params["redirect_uri"] == config[:redirect_uri]
    assert token_params["grant_type"] == "authorization_code"
    assert token_params["code"] == "code_test_value"
  end

  test "callback/2 with missing subject", %{config: config, callback_params: params} do
    {config, session_params} = authorize(config)

    expect_oauth2_access_token_request(uri: "/v1/token")

    expect_oauth2_user_request(Map.delete(@user_response, "subject"), uri: "/v1/profile")

    params = Map.put(params, "state", session_params.state)

    assert {:error, %MissingParamError{key: "subject"}} = AnyOAuth.callback(config, params)
  end

  test "callback/2 with blank subject", %{config: config, callback_params: params} do
    {config, session_params} = authorize(config)

    expect_oauth2_access_token_request(uri: "/v1/token")

    expect_oauth2_user_request(Map.put(@user_response, "subject", "   "), uri: "/v1/profile")

    params = Map.put(params, "state", session_params.state)

    assert {:error, %ArgumentError{}} = AnyOAuth.callback(config, params)
  end

  test "callback/2 with nullable profile fields", %{config: config, callback_params: params} do
    {config, session_params} = authorize(config)

    expect_oauth2_access_token_request(uri: "/v1/token")

    expect_oauth2_user_request(
      %{
        "subject" => "sub_5f0c2e6a9b1d4c3e8a7f6b5d4c3e2f1a",
        "name" => nil,
        "username" => nil,
        "email" => nil,
        "emailVerified" => false,
        "avatarUrl" => nil
      },
      uri: "/v1/profile"
    )

    params = Map.put(params, "state", session_params.state)

    assert {:ok, %{user: user}} = AnyOAuth.callback(config, params)

    assert user == %{
             "sub" => "sub_5f0c2e6a9b1d4c3e8a7f6b5d4c3e2f1a",
             "email_verified" => false
           }
  end

  test "callback/2 with error callback params", %{config: config, callback_params: params} do
    {config, session_params} = authorize(config)

    params =
      params
      |> Map.put("state", session_params.state)
      |> Map.put("error", "access_denied")
      |> Map.put("error_description", "User denied access")

    assert {:error, %CallbackError{message: "User denied access"}} =
             AnyOAuth.callback(config, params)
  end

  defp authorize(config) do
    assert {:ok, %{session_params: session_params}} = AnyOAuth.authorize_url(config)

    config =
      config
      |> Keyword.put(:token_url, TestServer.HTTP.url("/v1/token"))
      |> Keyword.put(:session_params, session_params)

    {config, session_params}
  end
end
