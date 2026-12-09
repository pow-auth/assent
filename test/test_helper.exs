Application.put_env(:assent, :http_adapter, Assent.HTTPAdapter.Httpc)

ExUnit.start()
