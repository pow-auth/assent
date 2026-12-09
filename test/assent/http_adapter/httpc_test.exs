defmodule Assent.HTTPAdapter.HttpcTest do
  use ExUnit.Case
  doctest Assent.HTTPAdapter.Httpc

  import ExUnit.CaptureLog

  alias Assent.HTTPAdapter.{Httpc, HTTPResponse}

  @httpc_opts []

  describe "request/5" do
    test "with network error" do
      _instance = TestServer.HTTP.start!()
      url = TestServer.HTTP.url()
      :ok = TestServer.HTTP.stop()

      assert {:error, {:failed_connect, error}} = Httpc.request(:get, url, nil, [], @httpc_opts)

      assert inet_error(error) == :econnrefused
    end

    test "with GET request" do
      TestServer.HTTP.handle()

      assert {:ok, response} = Httpc.request(:get, TestServer.HTTP.url(), nil, [], @httpc_opts)

      assert %HTTPResponse{} = response
      assert response.status == 200
      assert [_ | _] = response.headers
      assert response.body == "HTTP/1.1"
    end

    test "with UTF-8 response header and body" do
      header = "héllo 👋"
      body = "héllo 👋"

      TestServer.HTTP.handle(
        to: fn conn ->
          {:ok, request_body, conn} = Plug.Conn.read_body(conn, [])

          assert request_body == body
          assert Plug.Conn.get_req_header(conn, "x-name") == [header]
          assert Plug.Conn.get_req_header(conn, "content-length") == ["11"]

          conn
          |> Plug.Conn.put_resp_header("x-name", header)
          |> Plug.Conn.resp(200, body)
        end
      )

      assert {:ok, response} =
               Httpc.request(
                 :post,
                 TestServer.HTTP.url(),
                 body,
                 [{"x-name", header}],
                 @httpc_opts
               )

      assert response.status == 200
      assert {"x-name", header} in response.headers
      assert response.body == body
    end

    test "with `ssl: [verify: :verify_none]` option" do
      httpc_opts = Keyword.put(@httpc_opts, :ssl, verify: :verify_none)

      assert_raise ArgumentError,
                   "expected :verify in :ssl options to be :verify_peer, got: :verify_none",
                   fn ->
                     Httpc.request(:get, "https://localhost", nil, [], httpc_opts)
                   end

      assert_raise ArgumentError,
                   "expected :verify in :ssl options to be :verify_peer, got: :verify_none",
                   fn -> Httpc.request(:get, "http://localhost", nil, [], httpc_opts) end
    end

    test "with HTTPS request with an untrusted certificate" do
      TestServer.HTTP.start!(scheme: :https)

      assert capture_log(fn ->
               assert {:error, {:failed_connect, error}} =
                        Httpc.request(:get, TestServer.HTTP.url(), nil, [], @httpc_opts)

               assert {:tls_alert, _bad_certificate} = inet_error(error)
             end) =~ "Unknown CA"
    end

    @tag :tmp_dir
    test "with HTTPS request with a hostname mismatch", %{tmp_dir: tmp_dir} do
      TestServer.HTTP.start!(scheme: :https)
      setup_os_cacerts(tmp_dir)

      bad_host_url = TestServer.HTTP.url(host: "bad-host.localhost")

      assert capture_log(fn ->
               assert {:error, {:failed_connect, error}} =
                        Httpc.request(:get, bad_host_url, nil, [], @httpc_opts)

               assert {:tls_alert, _bad_certificate} = inet_error(error)
             end) =~ ":hostname_check_failed"
    end

    @tag :tmp_dir
    test "with HTTPS request", %{tmp_dir: tmp_dir} do
      TestServer.HTTP.start!(scheme: :https)
      TestServer.HTTP.handle()
      setup_os_cacerts(tmp_dir)

      assert {:ok, response} = Httpc.request(:get, TestServer.HTTP.url(), nil, [], @httpc_opts)
      assert response.status == 200
    end

    test "with HTTPS request with `ssl: [cacerts: ...]` option" do
      TestServer.HTTP.start!(scheme: :https)
      TestServer.HTTP.handle()

      httpc_opts = Keyword.put(@httpc_opts, :ssl, cacerts: TestServer.HTTP.cacerts())

      assert {:ok, response} = Httpc.request(:get, TestServer.HTTP.url(), nil, [], httpc_opts)
      assert response.status == 200
    end

    @tag :tmp_dir
    test "with HTTPS request with `ssl: [cacertfile: ...]` option", %{tmp_dir: tmp_dir} do
      TestServer.HTTP.start!(scheme: :https)
      TestServer.HTTP.handle()

      cacerts_path = write_test_cacerts(tmp_dir)
      httpc_opts = Keyword.put(@httpc_opts, :ssl, cacertfile: ~c"#{cacerts_path}")

      assert {:ok, response} = Httpc.request(:get, TestServer.HTTP.url(), nil, [], httpc_opts)
      assert response.status == 200
    end

    @tag :tmp_dir
    test "with HTTPS request with a hostname mismatch with `ssl: [verify_fun: ...]`", %{
      tmp_dir: tmp_dir
    } do
      TestServer.HTTP.start!(scheme: :https)
      TestServer.HTTP.handle()
      setup_os_cacerts(tmp_dir)

      bad_host_url = TestServer.HTTP.url(host: "bad-host.localhost")

      httpc_opts =
        Keyword.put(@httpc_opts, :ssl,
          verify_fun: {
            fn
              _cert, {:bad_cert, :hostname_check_failed}, state ->
                {:valid, state}

              _cert, {:bad_cert, reason}, _state ->
                {:fail, reason}

              _cert, {:extension, _extension}, state ->
                {:unknown, state}

              _cert, :valid, state ->
                {:valid, state}

              _cert, :valid_peer, state ->
                {:valid, state}
            end,
            nil
          }
        )

      assert {:ok, response} = Httpc.request(:get, bad_host_url, nil, [], httpc_opts)
      assert response.status == 200
    end

    test "with redirect response" do
      _instance = TestServer.HTTP.start!()
      location = TestServer.HTTP.url("/redirected")

      TestServer.HTTP.handle(
        to: fn conn ->
          conn
          |> Plug.Conn.put_resp_header("location", location)
          |> Plug.Conn.send_resp(302, "")
        end
      )

      assert {:ok, response} = Httpc.request(:get, TestServer.HTTP.url(), nil, [], @httpc_opts)
      assert response.status == 302
    end

    test "with `autoredirect: true` httpc option with redirect response to HTTPS with an untrusted certificate" do
      https_instance = TestServer.HTTP.start!(scheme: :https)
      # :httpc sends `GET HTTP/1.1` with bare location, this is a bug in OTP.
      # We set the path explicitly to avoid this issue.
      https_url = TestServer.HTTP.url(https_instance, "/")
      http_instance = TestServer.HTTP.start!()
      http_url = TestServer.HTTP.url(http_instance)
      httpc_opts = Keyword.put(@httpc_opts, :autoredirect, true)

      TestServer.HTTP.handle(
        http_instance,
        to: fn conn ->
          conn
          |> Plug.Conn.put_resp_header("location", https_url)
          |> Plug.Conn.resp(302, "")
        end
      )

      capture_log(fn ->
        assert {:error, {:failed_connect, error}} =
                 Httpc.request(:get, http_url, nil, [], httpc_opts)

        assert {:tls_alert, _bad_certificate} = inet_error(error)
      end)
    end

    @tag tmp_dir: true
    test "with `autoredirect: true` httpc option with request response to HTTPS", %{
      tmp_dir: tmp_dir
    } do
      https_instance = TestServer.HTTP.start!(scheme: :https)
      # :httpc sends `GET HTTP/1.1` with bare location, this is a bug in OTP.
      # We set the path explicitly to avoid this issue.
      https_url = TestServer.HTTP.url(https_instance, "/")

      TestServer.HTTP.handle(https_instance)
      setup_os_cacerts(tmp_dir)

      http_instance = TestServer.HTTP.start!()
      http_url = TestServer.HTTP.url(http_instance)
      httpc_opts = Keyword.put(@httpc_opts, :autoredirect, true)

      TestServer.HTTP.handle(
        http_instance,
        to: fn conn ->
          conn
          |> Plug.Conn.put_resp_header("location", https_url)
          |> Plug.Conn.resp(302, "")
        end
      )

      assert {:ok, response} = Httpc.request(:get, http_url, nil, [], httpc_opts)
      assert response.status == 200
    end

    @tag :tmp_dir
    test "with HTTPS request with no other dependency starting `:ssl`", %{tmp_dir: tmp_dir} do
      TestServer.HTTP.start!(scheme: :https)
      TestServer.HTTP.handle("/", method: :get)

      cacerts_path = write_test_cacerts(tmp_dir)

      code =
        """
        {:ok, %{status: 200}} =
          Assent.HTTPAdapter.Httpc.request(:get, "#{TestServer.HTTP.url()}", nil, [],
            ssl: [cacertfile: ~c"#{cacerts_path}"]
          )
        """

      assert {_stdout, 0} = mix_run(tmp_dir, code)
    end
  end

  defp inet_error([_, {:inet, [:inet], error}]), do: error

  defp mix_run(tmp_dir, code) do
    deps = ["{:assent, path: \"#{File.cwd!()}\"}"]
    test_app_dir = Path.join(tmp_dir, "test_app")
    :ok = File.mkdir_p!(test_app_dir)

    File.write!(
      Path.join(test_app_dir, "mix.exs"),
      """
      defmodule TestApp.MixProject do
        use Mix.Project

        def project do
          [
            app: :test_app,
            version: "0.1.0",
            deps_path: "#{Path.join(File.cwd!(), "deps")}",
            deps: [#{Enum.join(deps, ",")}]
          ]
        end
      end
      """
    )

    File.cd!(test_app_dir, fn ->
      {_stdout, 0} = System.cmd("mix", ["deps.get"])
      {_stdout, 0} = System.cmd("mix", ["compile"])

      System.cmd("mix", ["run", "-e", code], stderr_to_stdout: true)
    end)
  end

  defp write_test_cacerts(tmp_dir) do
    path = Path.join(tmp_dir, "cacerts.pem")

    pem =
      TestServer.HTTP.cacerts()
      |> Enum.map(&{:Certificate, &1, :not_encrypted})
      |> :public_key.pem_encode()

    :ok = File.write!(path, pem)

    path
  end

  defp setup_os_cacerts(tmp_dir) do
    # Replace the OS trust store with Test Server's CA certificates
    :ok = :public_key.cacerts_load(write_test_cacerts(tmp_dir))
    :ok = on_exit(fn -> :public_key.cacerts_clear() end)
  end
end
