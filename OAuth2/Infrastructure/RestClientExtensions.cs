using System.Net;
using OAuth2.Client;
using RestSharp;

namespace OAuth2.Infrastructure
{
    public static class RestClientExtensions
    {
        public static IRestResponse ExecuteAndVerify(this IRestClient client, IRestRequest request)
        {

            ServicePointManager.SecurityProtocol = SecurityProtocolType.Ssl3 | SecurityProtocolType.Tls12 | SecurityProtocolType.Tls11 | SecurityProtocolType.Tls;
            var response = client.Execute(request);
            if (response.StatusCode != HttpStatusCode.OK || response.Content.IsEmpty())
            {
                throw new UnexpectedResponseException(response);
            }
            return response;
        }
    }
}